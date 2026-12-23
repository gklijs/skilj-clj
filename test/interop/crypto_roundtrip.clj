(ns interop.crypto-roundtrip
  "Checks skilj-clj's encryption against skilj-core's own code, both ways,
  through scripts/crypto-probe: Clojure writes the key file and protects
  payloads that Rust reveals, and Rust protects payloads that Clojure
  reveals. Run by scripts/encryption-interop.sh.

    clojure -M:test -m interop.crypto-roundtrip <crypto-probe binary> <scratch dir> [<database url>]

  With a database, also checks the keys themselves: a data key Clojure
  provisions is the one Rust finds for the subject, and the other way round."
  (:require [clojure.java.shell :as sh]
            [skilj.core :as skilj]
            [clojure.string :as str]
            [skilj.encryption :as enc]
            [skilj.db]
            [skilj.json :as json]))

(def ^:private fields
  [{:field "ssn" :subject-key "customer" :subject-field "customer_id"}
   {:field "address.street" :subject-key "customer" :subject-field "customer_id"}
   {:field "note" :subject-key "agent" :subject-field "agent.id"}])

(def ^:private payloads
  [{"customer_id" "c-1" "ssn" "123-45-6789" "address" {"street" "Main 1" "city" "Utrecht"}
    "note" "kept" "agent" {"id" 42}}
   {"customer_id" 7 "ssn" "ünïcödé ✓" "address" {"city" "x"}}
   {"customer_id" "c-2" "ssn" nil}
   {"customer_id" "c-3"}])

(defn- expected
  "What revealing a protected payload gives: each sensitive value as the
  text that was encrypted (a null becomes \"null\"), as skilj reveals it."
  [payload]
  (let [keys (into {} (map (fn [s] [s {:id s :data-key (enc/random-bytes 32)}])) (enc/subjects fields payload))
        protected (:payload (enc/protect fields payload keys))]
    (enc/reveal fields protected (fn [k v] (:data-key (get keys [k v]))))))

(defn- probe [binary & args]
  (let [{:keys [exit out err]} (apply sh/sh binary args)]
    (when-not (zero? exit) (throw (ex-info err {:args args})))
    (str/trim out)))

(defn -main [binary dir & [url]]
  (let [key-file (str dir "/master.json")
        provider (enc/key-file-provider key-file)
        fields-json (json/write-str (enc/->json fields))
        failures (atom 0)
        check (fn [what expected actual]
                (let [same? (= expected actual)]
                  (println (if same? "  same " "  DIFF ") what)
                  (when-not same?
                    (swap! failures inc)
                    (println "    expected:" (pr-str expected))
                    (println "    actual:  " (pr-str actual)))))]
    (doseq [[i payload] (map-indexed vector payloads)]
      (let [subjects (enc/subjects fields payload)
            keys (into {} (map (fn [s] [s {:id (str/join "/" s) :data-key (enc/random-bytes 32)}])) subjects)
            {:keys [payload] :as protected} (enc/protect fields payload keys)
            wraps (into {} (map (fn [[[k v] {:keys [data-key]}]]
                                  (let [w ((:wrap provider) data-key)]
                                    [(str k "/" v) {"version" (:version w) "wrapped" (apply str (map #(format "%02x" (bit-and % 0xff)) (:ciphertext w)))}])))
                        keys)]
        (check (str "payload " i ": Rust reveals what Clojure protected")
               (expected (nth payloads i))
               (json/read-str (probe binary key-file "decrypt" fields-json (json/write-str payload) (json/write-str wraps)))))
      (let [{:strs [payload keys]} (json/read-str (probe binary key-file "encrypt" fields-json (json/write-str payload)))
            data-keys (into {} (map (fn [[subject {:strs [version wrapped]}]]
                                      [subject ((:unwrap provider)
                                                {:version version
                                                 :ciphertext (byte-array (map #(unchecked-byte (Integer/parseInt (apply str %) 16))
                                                                              (partition 2 wrapped)))})]))
                            keys)
            revealed (enc/reveal fields (json/read-str payload) (fn [k v] (get data-keys (str k "/" v))))]
        (check (str "payload " i ": Clojure reveals what Rust protected") (expected (nth payloads i)) revealed)))
    (when url
      (let [app (skilj/start! {:database-url url :background? false :key-provider provider
                               :contexts {"vault" {:event-types [{:name "Noted" :schema {"type" "object"}}]}
                                          "safe" {:event-types [{:name "Noted" :schema {"type" "object"}}]}}})
            ks (:key-service app)
            ds (:ds app)]
        (try
          (let [clj-key (:data-key (enc/provision! ks ds "vault" "customer" "from-clojure"))]
            (check "Rust finds the key Clojure provisioned"
                   "secret 1"
                   (probe binary key-file "db-decrypt" url "vault" "customer" "from-clojure"
                          (enc/encrypt-leaf clj-key "secret 1")))
            (check "Clojure finds the key Rust provisioned"
                   "secret 2"
                   (let [ct (probe binary key-file "db-encrypt" url "vault" "customer" "from-rust" "secret 2")]
                     (enc/decrypt-leaf (enc/active-data-key ks ds "vault" "customer" "from-rust") ct)))
            (check "one key per subject, whoever provisioned it"
                   [1 1]
                   (mapv :n (skilj.db/query ds ["SELECT count(*) AS n FROM bc_vault.encryption_keys GROUP BY subject_value
                                                 ORDER BY subject_value"]))))
          ;; Master key rotation and assignment, each side after the other.
          ((requiring-resolve 'skilj.access/ensure-admin!) ds)
          (let [row (fn [ctx subject] (first (skilj.db/query ds [(str "SELECT key_provider, master_key_version FROM bc_" ctx
                                                                       ".encryption_keys WHERE subject_value = ?") subject])))
                trail (fn [kind] (mapv #(dissoc (json/read-str (:payload %)) "actor_role_id")
                                       (skilj.db/query ds ["SELECT payload FROM bc_admin.events WHERE event_type_name = ? ORDER BY sequence" kind])))
                rust-rotated (probe binary key-file "db-rotate" url)
                _ (enc/provision! ks ds "vault" "customer" "after-rust-rotation")
                clj-rotated ((requiring-resolve 'skilj.master-keys/rotate!) ds provider nil {})
                rust-key (probe binary key-file "db-encrypt" url "vault" "customer" "after-clojure-rotation" "secret 3")]
            (check "Rust rotates the default key" "2" rust-rotated)
            (check "Clojure wraps new keys under Rust's version" {:key_provider "file" :master_key_version 2}
                   (row "vault" "after-rust-rotation"))
            (check "Rust reads a key Clojure wrapped under the new version" "secret 4"
                   (probe binary key-file "db-decrypt" url "vault" "customer" "after-rust-rotation"
                          (enc/encrypt-leaf (enc/active-data-key ks ds "vault" "customer" "after-rust-rotation") "secret 4")))
            (check "Clojure rotates after it" 3 clj-rotated)
            (check "Rust wraps new keys under Clojure's version" {:key_provider "file" :master_key_version 3}
                   (row "vault" "after-clojure-rotation"))
            (check "Clojure reads it" "secret 3"
                   (enc/decrypt-leaf (enc/active-data-key ks ds "vault" "customer" "after-clojure-rotation") rust-key))
            (check "both rotations recorded alike"
                   [{"provider" "file" "version" 2 "previous_version" nil "reason" "requested" "retire_immediately" false}
                    {"provider" "file" "version" 3 "previous_version" 2 "reason" "requested" "retire_immediately" false}]
                   (trail "EncryptionMasterKeyRotated"))
            (check "the key's state" {:provider "file" :version 3 :rewrapped_at nil :retired_below 1}
                   (select-keys (first (skilj.db/query ds ["SELECT * FROM encryption_master_keys WHERE provider = 'file'"]))
                                [:provider :version :rewrapped_at :retired_below]))
            (let [st ((requiring-resolve 'skilj.master-keys/assign!) ds ks "vault" "tenant" true nil)
                  rust-ct (probe binary key-file "db-encrypt" url "vault" "customer" "in-tenant" "secret 5")
                  rust-assigned (probe binary key-file "db-assign" url "safe" "other")
                  _ (enc/provision! ks ds "safe" "customer" "in-other")]
              (check "Clojure assigns a context its own key" "file:tenant" (:provider st))
              (check "Rust wraps that context's keys with it" {:key_provider "file:tenant" :master_key_version 1}
                     (row "vault" "in-tenant"))
              (check "Clojure reads them" "secret 5"
                     (enc/decrypt-leaf (enc/active-data-key ks ds "vault" "customer" "in-tenant") rust-ct))
              (check "Rust assigns another context its own key" "file:other" rust-assigned)
              (check "Clojure wraps that context's keys with it" {:key_provider "file:other" :master_key_version 1}
                     (row "safe" "in-other"))
              (check "Rust reads them" "secret 6"
                     (probe binary key-file "db-decrypt" url "safe" "customer" "in-other"
                            (enc/encrypt-leaf (enc/active-data-key ks ds "safe" "customer" "in-other") "secret 6")))
              (check "both assignments recorded alike"
                     [{"provider" "file:tenant" "bounded_context" "vault" "previous_provider" "file" "created" true}
                      {"provider" "file:other" "bounded_context" "safe" "previous_provider" "file" "created" true}]
                     (trail "EncryptionKeyAssigned"))))
          (finally (skilj/stop! app)))))
    (println @failures "differ")
    (System/exit (if (zero? @failures) 0 1))))
