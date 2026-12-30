(ns skilj.vault-test
  "The Vault Transit provider against real Vault 1.17 and OpenBao 2.1.0 in
  containers, as skilj's `vault_transit_container.rs` checks its own: each
  refusal's status, a batch with failed items, `min_decryption_version`,
  creating, deleting and a token without the right; then the engine's
  lifecycle on Vault, against a real Postgres (SKILJ_TEST_DATABASE_URL).
  Skipped, with a `skipping:` line, when Docker can't start a container."
  (:require [clojure.edn :as edn]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [next.jdbc :as jdbc]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.master-keys :as mk]
            [skilj.vault :as vault])
  (:import (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse HttpResponse$BodyHandlers)
           (java.time Duration)))

(def ^:private root-token "myroot")

;; --- the servers ----------------------------------------------------------------

(defn- http ^HttpResponse [method address path body]
  (.send (HttpClient/newHttpClient)
         (-> (HttpRequest/newBuilder (URI/create (str address "/v1/" path)))
             (.timeout (Duration/ofSeconds 2))
             (.header "X-Vault-Token" root-token)
             (.method method (if body (HttpRequest$BodyPublishers/ofString (json/write-str body))
                                 (HttpRequest$BodyPublishers/noBody)))
             (.build))
         (HttpResponse$BodyHandlers/ofString)))

(defn- admin!
  "A root-token write, for setting a server up."
  [address path body]
  (let [response (http "POST" address path body)]
    (when-not (<= 200 (.statusCode response) 299)
      (throw (ex-info (str path ": " (.statusCode response) " " (.body response)) {})))
    (when-not (str/blank? (.body response)) (json/read-str (.body response)))))

(defn- token-with
  "A token whose policy allows `capabilities` on `path` only."
  [address path capabilities]
  (let [name (str "p" (subs (ids/token-id) 0 12))]
    (admin! address (str "sys/policies/acl/" name)
            {"policy" (str "path \"" path "\" { capabilities = " (json/write-str capabilities) " }")})
    (get-in (admin! address "auth/token/create" {"policies" [name]}) ["auth" "client_token"])))

(defn- start-server
  "Vault's or OpenBao's dev mode, root token `myroot`, with Transit enabled
  and a key `skilj`: `{:address .. :container ..}`, or nil when Docker can't
  start it."
  [label image env-prefix]
  (let [{:keys [exit out err]} (try (sh/sh "docker" "run" "-d" "--rm" "-p" "127.0.0.1::8200"
                                           "-e" (str env-prefix "_DEV_ROOT_TOKEN_ID=" root-token)
                                           "-e" (str env-prefix "_DEV_LISTEN_ADDRESS=0.0.0.0:8200")
                                           image)
                                    (catch java.io.IOException e {:exit -1 :err (.getMessage e)}))]
    (if-not (zero? exit)
      (do (println "skipping: starting the" label "container failed (is Docker running?):" (str/trim (str err))) nil)
      (let [container (str/trim out)
            address (str "http://" (first (str/split-lines (:out (sh/sh "docker" "port" container "8200")))))
            healthy? #(try (= 200 (.statusCode (http "GET" address "sys/health" nil))) (catch Exception _ false))]
        (if-not (some (fn [_] (or (healthy?) (do (Thread/sleep 250) false))) (range 480))
          (do (sh/sh "docker" "stop" container)
              (println "skipping: the" label "container never answered its health check") nil)
          (do (admin! address "sys/mounts/transit" {"type" "transit"})
              (admin! address "transit/keys/skilj" {"type" "aes256-gcm96"})
              {:label label :address address :container container}))))))

(def ^:dynamic *servers* nil)

(defn- with-servers [f]
  (let [servers (vec (keep identity [(start-server "Vault" "hashicorp/vault:1.17" "VAULT")
                                     (start-server "OpenBao" "openbao/openbao:2.1.0" "BAO")]))]
    (try (binding [*servers* servers] (f))
         (finally (doseq [{:keys [container]} servers] (sh/sh "docker" "stop" container))))))

(use-fixtures :once with-servers)

(defn- error-of [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))

(defn- item-error [r] (when (instance? Throwable r) (:skilj/error (ex-data r))))

(defn- bytes-of [n] (byte-array 32 (byte n)))

(defn- same-bytes? [a b] (java.util.Arrays/equals ^bytes a ^bytes b))

;; --- the provider on its own --------------------------------------------------------

(defn- check-provider [{:keys [address label]}]
  (testing label
    (let [vault (vault/vault-transit-provider address "skilj" root-token)
          data-key (bytes-of 42)
          v1 ((:wrap vault) data-key)
          bad {:version 1 :ciphertext (.getBytes "vault:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")}]
      (is (= "vault-transit:transit/skilj" (:name vault)))
      (testing "wrap and unwrap; the version is read from the ciphertext"
        (is (= 1 (:version v1)))
        (is (str/starts-with? (String. ^bytes (:ciphertext v1)) "vault:v1:"))
        (is (same-bytes? data-key ((:unwrap vault) v1))))
      (testing "a batch rewrap with one bad item: the others are rewrapped, the bad one is the key's refusal"
        (is (= 2 ((:rotate vault))))
        (let [results ((:rewrap vault) [v1 bad v1])]
          (is (= 3 (count results)))
          (is (= [2 :encryption-decrypt-failed 2]
                 (mapv #(or (item-error %) (:version %)) results)))
          (is (every? #(= :encryption-decrypt-failed (item-error %)) ((:rewrap vault) [bad bad])))
          (is (same-bytes? data-key ((:unwrap vault) (first results))))))
      (let [v2 (first ((:rewrap vault) [v1]))
            data-keys [(bytes-of 1) (bytes-of 2) (bytes-of 3)]
            wrapped ((:wrap-batch vault) data-keys)]
        (testing "the batch operations: wraps under the latest version, unwraps of both versions read per item"
          (is (= [2 2 2] (mapv :version wrapped)))
          (let [unwrapped ((:unwrap-batch vault) [v1 bad (nth wrapped 2) (first wrapped)])]
            (is (same-bytes? data-key (nth unwrapped 0)))
            (is (= :encryption-decrypt-failed (item-error (nth unwrapped 1))))
            (is (same-bytes? (nth data-keys 2) (nth unwrapped 2)))
            (is (same-bytes? (nth data-keys 0) (nth unwrapped 3))))
          (is (every? #(= :encryption-decrypt-failed (item-error %)) ((:unwrap-batch vault) [bad bad]))))
        (testing "retiring: the server itself refuses the old version, and says so"
          ((:retire-below vault) 2)
          (let [retired ((:unwrap-batch vault) [v1 v2 bad])]
            (is (= :encryption-key-version-retired (item-error (nth retired 0))))
            (is (= 1 (:version (ex-data (nth retired 0)))))
            (is (same-bytes? data-key (nth retired 1)))
            (is (= :encryption-key-version-retired (item-error (nth retired 2)))
                "a refused ciphertext of a retired version reads as retired"))
          (is (every? #(= :encryption-key-version-retired (item-error %)) ((:unwrap-batch vault) [v1 v1])))
          (is (= :encryption-key-version-retired (error-of #((:unwrap vault) v1))))
          (is (= {:latest 2 :min-decryption 2} ((:versions vault)))))
        (testing "another key's material, and a key that doesn't exist: refused as the key's verdict"
          (let [other ((:key vault) "other-material")
                missing ((:key vault) "never-created")]
            (is (= "vault-transit:transit/other-material" (:name other)))
            (is (true? ((:create other))) "created")
            (is (false? ((:create other))) "exists: not created again")
            (is (false? ((:create vault))) "an existing key is never claimed")
            (is (= :encryption-decrypt-failed (error-of #((:unwrap other) v2))))
            (is (= :encryption-decrypt-failed (error-of #((:unwrap missing) v2))))
            (doseq [k [other missing]]
              (is (= [:encryption-decrypt-failed :encryption-decrypt-failed]
                     (mapv item-error ((:unwrap-batch k) [v2 v2])))
                  (:name k)))
            ((:delete other))
            (is (some? (error-of #((:versions other)))) "deleted")))
        (testing "a key name skilj refuses"
          (is (= :encryption-key-provider-refused (error-of #((:key vault) "no/slashes")))))
        (testing "a mount that isn't there is the server refusing the request, no verdict"
          (let [unmounted (vault/vault-transit-provider address "skilj" root-token :mount "not-mounted")]
            (is (= "vault-transit:not-mounted/skilj" (:name unmounted)))
            (is (= :encryption-key-provider-refused (error-of #((:unwrap unmounted) v2))))
            (is (= :encryption-key-provider-refused (error-of #((:unwrap-batch unmounted) [v2 v2]))))))
        (testing "a token without the right is no verdict on the data key"
          (let [limited (vault/vault-transit-provider address "skilj" (token-with address "transit/keys/skilj" ["read"]))]
            (is (= :encryption-key-provider-refused (error-of #((:unwrap limited) v2))))
            (is (= :encryption-key-provider-refused (error-of #((:unwrap-batch limited) [v2 v2]))))
            (is (= :encryption-key-provider-refused (error-of #((:wrap-batch limited) data-keys))))
            (is (= {:latest 2 :min-decryption 2} ((:versions limited))) "it may read the key")))
        (testing "one that may create but not read can't claim an existing key"
          (let [blind (vault/vault-transit-provider address "skilj" (token-with address "transit/keys/*" ["create" "update"]))]
            (is (some? (error-of #((:create blind)))) "refused, not claimed")))
        (testing "a token file is read for every request"
          (let [file (java.io.File/createTempFile "vault-token" ".txt")]
            (try
              (spit file "not-a-token\n")
              (let [p (vault/vault-transit-provider address "skilj" nil :token-file (.getPath file))]
                (is (= :encryption-key-provider-refused (error-of #((:versions p)))))
                (spit file (str root-token "\n"))
                (is (= 2 (:latest ((:versions p))))))
              (finally (.delete file)))))
        (testing "nothing listening: unavailable"
          (let [gone (vault/vault-transit-provider "http://127.0.0.1:1" "skilj" root-token)]
            (is (= :encryption-key-provider-unavailable (error-of #((:versions gone)))))
            (is (= :encryption-key-provider-unavailable (error-of #((:unwrap-batch gone) [v2]))))
            (is (= :encryption-key-provider-unavailable (error-of #((:wrap-batch gone) data-keys))))))))))

(deftest the-provider-against-vault-and-openbao
  (if (empty? *servers*)
    (println "skipping: no Vault or OpenBao container")
    (doseq [server *servers*] (check-provider server))))

;; --- the lifecycle, end to end ---------------------------------------------------------

(def ^:private admin-url (System/getenv "SKILJ_TEST_DATABASE_URL"))

(defn- with-db [f]
  (let [name (str "skilj_clj_" (subs (ids/token-id) 0 12))
        {:keys [jdbc-url username password] :as spec} (db/parse-url admin-url)
        admin (jdbc/get-datasource {:jdbcUrl jdbc-url :user username :password password})
        [base query] (str/split jdbc-url #"\?" 2)]
    (jdbc/execute! admin [(str "CREATE DATABASE " name)])
    (try (f (assoc spec :jdbc-url (str (subs base 0 (inc (str/last-index-of base "/"))) name
                                       (when query (str "?" query)))))
         (finally (jdbc/execute! admin [(str "DROP DATABASE " name " WITH (FORCE)")])))))

(def ^:private patient-schema
  {"type" "object" "properties" {"patient_id" {"type" "string"} "name" {"type" "string"}}
   "required" ["patient_id" "name"]})

(def ^:private clinic
  (let [name-field [{:field "name" :subject-key "patient" :subject-field "patient_id"}]]
    {:event-types [{:name "Registered" :schema patient-schema
                    :tag-mappings [{:key "patient" :field "patient_id"}]
                    :sensitive-fields name-field}]
     :command-types [{:name "Register" :schema patient-schema
                      :tag-mappings [{:key "patient" :field "patient_id"}]
                      :sensitive-fields name-field
                      :decide (fn [p _ _] (skilj/accept (skilj/event "Registered" p)))}]}))

(defn- counting
  "The provider with each of its operations counted in `calls`."
  [provider calls]
  (into {} (map (fn [[k f]] [k (if (fn? f) (fn [& args] (swap! calls update k (fnil inc 0)) (apply f args)) f)]))
        provider))

(defn- key-rows [app]
  (db/query (:ds app) ["SELECT subject_value, key_provider, master_key_version FROM bc_clinic.encryption_keys
                        WHERE status = 'active' ORDER BY subject_value"]))

(defn- names [app]
  (mapv #(get-in (skilj/reveal app "clinic" %) [:payload :name]) (skilj/events app "clinic")))

(deftest the-lifecycle-on-vault
  (let [server (first *servers*)]
    (cond
      (nil? server) (println "skipping: no Vault container")
      (nil? admin-url) (println "SKILJ_TEST_DATABASE_URL not set; skipping database tests")
      :else
      (with-db
        (fn [url]
          (let [{:keys [address]} server
                key (str "lifecycle-" (subs (ids/token-id) 0 8))
                _ (admin! address (str "transit/keys/" key) {"type" "aes256-gcm96"})
                calls (atom {})
                provider (counting (vault/vault-transit-provider address key root-token) calls)
                pname (str "vault-transit:transit/" key)
                start #(skilj/start! {:database-url url :contexts {"clinic" clinic} :background? false
                                      :key-provider provider
                                      :master-key-rotation {:retire-after Duration/ZERO}})
                app (start)]
            (try
              (doseq [[id n] [["p1" "Ada"] ["p2" "Grace"] ["p3" "Barbara"]]]
                (is (= :accepted (:outcome (skilj/submit! app "clinic" "Register" {:patient_id id :name n})))))
              (is (= [[pname 1] [pname 1] [pname 1]] (mapv (juxt :key_provider :master_key_version) (key-rows app))))
              (testing "a rotation is rewrapped inside Vault, in one batch, then retired by Vault itself"
                (mk/rotate! (:ds app) provider nil {})
                (reset! calls {})
                (skilj/run-master-keys! app)
                (is (= [2 2 2] (mapv :master_key_version (key-rows app))))
                (is (= 1 (:rewrap @calls)) "one batch rewrap")
                (is (nil? (:unwrap @calls)) "the data keys never left Vault")
                (skilj/run-master-keys! app)
                (is (= 2 (:retired_below (mk/state (:ds app) pname))))
                (is (= 2 (get-in (admin! address (str "transit/keys/" key "/config") {}) ["data" "min_decryption_version"]))
                    "Vault refuses version 1 now")
                (enc/clear-cache! (:key-service app))
                (is (= ["Ada" "Grace" "Barbara"] (names app))))
              (testing "a context's own key, created at Vault: the data keys move to it in batches"
                (mk/assign! (:ds app) (:key-service app) "clinic" (str key "-clinic") true "r1")
                (skilj/run-master-keys! app)
                (is (= (repeat 3 (str pname "-clinic")) (mapv :key_provider (key-rows app))))
                (is (= ["Ada" "Grace" "Barbara"] (names app))))
              (testing "back on the default key, the unused key is deleted at Vault after its grace"
                (mk/assign! (:ds app) (:key-service app) "clinic" nil false "r1")
                (skilj/run-master-keys! app)
                (is (= (repeat 3 pname) (mapv :key_provider (key-rows app))))
                (skilj/run-master-keys! app)
                (is (nil? (mk/state (:ds app) (str pname "-clinic"))))
                (is (= 404 (.statusCode (http "GET" address (str "transit/keys/" key "-clinic") nil))) "gone at Vault")
                (is (= ["Ada" "Grace" "Barbara"] (names app))))
              (finally (skilj/stop! app)))
            (testing "a restart checks the stored data keys against Vault and reads them"
              (let [app (start)]
                (try (is (= ["Ada" "Grace" "Barbara"] (names app)))
                     (finally (skilj/stop! app)))))))))))

(deftest vault-transit-provider-validates-key-and-mount
  (let [address "https://vault.example:8200"]
    (testing "invalid initial key names are refused"
      (doseq [bad-key ["" "../x" "a/b" "bad key" (apply str (repeat 65 "a")) nil 123 :skilj]]
        (is (= :encryption-key-provider-refused
               (error-of #(vault/vault-transit-provider address bad-key "tok")))
            (str "expected refusal for key " (pr-str bad-key)))))
    (testing "invalid :mount values are refused"
      (doseq [bad-mount ["" "/" "///" "." ".." "a/../b" "a/./b" "a//b"
                         "transit?x=1" "transit#f" "transit%20"
                         (apply str (repeat 65 "m"))
                         (str "team/" (apply str (repeat 65 "m")))
                         false 123 :transit]]
        (is (= :encryption-key-provider-refused
               (error-of #(vault/vault-transit-provider address "skilj" "tok" :mount bad-mount)))
            (str "expected refusal for mount " (pr-str bad-mount)))))
    (testing "valid single- and multi-segment mounts and 64-char segments are accepted"
      (let [seg64 (apply str (repeat 64 "m"))
            key64 (apply str (repeat 64 "k"))]
        (doseq [[mount expected] [[nil "vault-transit:transit/skilj"]
                                  ["transit" "vault-transit:transit/skilj"]
                                  ["/transit/" "vault-transit:transit/skilj"]
                                  ["team-a/transit" "vault-transit:team-a/transit/skilj"]
                                  ["prod_1.0/crypto-transit" "vault-transit:prod_1.0/crypto-transit/skilj"]
                                  ["/team-a/prod_1.0/transit/" "vault-transit:team-a/prod_1.0/transit/skilj"]
                                  [seg64 (str "vault-transit:" seg64 "/skilj")]]]
          (is (= expected (:name (vault/vault-transit-provider address "skilj" "tok" :mount mount)))))
        (is (= (str "vault-transit:transit/" key64)
               (:name (vault/vault-transit-provider address key64 "tok"))))))
    (testing "vault-transit-provider-from-env enforces the same key and mount validation"
      (let [env (-> (into {} (System/getenv))
                    (dissoc "VAULT_TOKEN_FILE" "VAULT_NAMESPACE")
                    (assoc "VAULT_ADDR" address "VAULT_TOKEN" "tok"))
            expr (pr-str '(do
                            (require 'skilj.vault)
                            (let [err (fn [f] (try (f) nil (catch clojure.lang.ExceptionInfo e (:skilj/error (ex-data e)))))]
                              (pr {:bad-key (err #(skilj.vault/vault-transit-provider-from-env "../x"))
                                   :bad-mount (err #(skilj.vault/vault-transit-provider-from-env "skilj" :mount "a/../b"))
                                   :false-mount (err #(skilj.vault/vault-transit-provider-from-env "skilj" :mount false))
                                   :valid-name (:name (skilj.vault/vault-transit-provider-from-env "skilj" :mount "team-a/transit"))}))))
            {:keys [exit out err]} (sh/sh "java" "-cp" (System/getProperty "java.class.path") "clojure.main" "-e" expr :env env)]
        (is (zero? exit) (str "subprocess failed: " err))
        (is (= {:bad-key :encryption-key-provider-refused
                :bad-mount :encryption-key-provider-refused
                :false-mount :encryption-key-provider-refused
                :valid-name "vault-transit:team-a/transit/skilj"}
               (edn/read-string (str/trim out))))))))
