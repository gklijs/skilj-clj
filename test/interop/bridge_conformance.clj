(ns interop.bridge-conformance
  "Runs the skilj side of skilj's message-broker bridges (scripts/bridge-probe:
  skilj-kafka's, skilj-amqp's and skilj-nats's dispatch_inbound_message, and
  skilj-bridge's batches, parked-delivery reports, blob offload and outbound
  cycle) against a skilj (Rust) server and against skilj-clj's REST surface
  on the same database, and compares what each answered and what each run
  stored: the events, the parked deliveries and the read cursors. Run by
  scripts/bridge-conformance.sh.

    clojure -M:test -m interop.bridge-conformance <database-url> <rust base url> <probe binary>

  Each server gets credentials of its own, minted alike, and a unique word
  the probe puts in its topic, stream and key names. Sequences, blob ids,
  token ids and generated ids are masked; a token id is shown as the role the
  probe gave its token."
  (:require [clojure.string :as str]
            [interop.banking :as banking]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.json :as json])
  (:import (java.io BufferedReader InputStreamReader)
           (java.lang ProcessBuilder$Redirect)))

(def ^:private ref-schema
  {"type" "object" "properties" {"$blob" {"type" "string"} "sha256" {"type" "string"} "size" {"type" "integer"}
                                 "media_type" {"type" "string"}}})

(def ^:private document-filed
  "A type with blob fields that an inbound bridge records."
  {:name "DocumentFiled"
   :schema {"type" "object" "properties" {"id" {"type" "string"} "customer" {"type" "string"}
                                          "doc" ref-schema "scan" ref-schema "note" {"type" "string"}}}
   :tag-mappings [{:key "document" :field "id"}]
   :blob-fields [{:field "doc"} {:field "scan" :subject-key "customer" :subject-field "customer"}]
   :external-creation-allowed true :event-read-allowed true})

(def ^:private context
  (-> banking/context
      (assoc-in [:event-types 0 :event-read-allowed] true)
      (update :event-types conj document-filed)))

(def ^:private uniques
  "Each server's unique word: no hex digits, so it can't turn up in a hash."
  {:rust "rsrv" :clj "qsrv"})

(defn- tokens!
  "Credentials for one run, by the role the probe gives each. Readers start
  after `latest`, so a run consumes only its own events."
  [app latest]
  (let [reader #(skilj/create-event-read-token! app "banking" % {:start-from :at-sequence :start-at-sequence latest})]
    {"external" (skilj/create-external-event-token! app "banking" "MoneyDeposited")
     "external_denied" (skilj/create-external-event-token! app "banking" "MoneyWithdrawn")
     "deposit" (skilj/create-command-token! app "banking" "DepositMoney")
     "withdraw" (skilj/create-command-token! app "banking" "WithdrawMoney")
     "filed" (skilj/create-external-event-token! app "banking" "DocumentFiled")
     "reader" (reader "MoneyDeposited")
     "reader_p0" (reader "MoneyDeposited")
     "reader_p1" (reader "MoneyDeposited")
     "reader_fail" (reader "MoneyDeposited")
     "reader_filed" (reader "DocumentFiled")}))

(defn- probe!
  "The probe's output lines against `base`. Its log goes to stderr."
  [probe base unique credentials]
  (let [process (-> (ProcessBuilder. ^java.util.List [probe base unique (json/write-str credentials)])
                    (.redirectError ProcessBuilder$Redirect/INHERIT)
                    (.start))
        lines (with-open [r (BufferedReader. (InputStreamReader. (.getInputStream process)))]
                (doall (line-seq r)))]
    (when-not (zero? (.waitFor process))
      (throw (ex-info (str "the probe failed against " base) {:lines lines})))
    lines))

(defn- generated?
  "Whether `v` is an id skilj generated: 32 hex digits, as its correlation
  ids and command ids are."
  [v]
  (and (string? v) (re-matches #"[0-9a-f]{32}" v)))

(defn- mask
  "`x` with what differs between two runs of the same steps masked:
  sequences, blob ids and hashes, epochs, and generated correlation and
  causation ids. Supplied ids are kept."
  [x]
  (cond
    (map? x) (into (sorted-map)
                   (map (fn [[k v]]
                          [k (cond
                               (and (#{"sequence" "$blob" "sha256" "epoch"} k) (some? v)) "<masked>"
                               (and (#{"correlationId" "causationId"} k) (generated? v)) "<generated>"
                               :else (mask v))]))
                   x)
    (sequential? x) (mapv mask x)
    :else x))

(defn- unmark
  "`s` with the run's unique word, and each token id, replaced by what they
  stand for."
  [s unique token-roles]
  (reduce (fn [s [id role]] (str/replace s id (str "<" role ">")))
          (str/replace s unique "%u")
          token-roles))

(defn- events
  "The events a run stored, `(start, end]`, in order."
  [ds start end unique token-roles]
  (for [row (db/query ds ["SELECT sequence, event_type_name, payload, metadata_client_id, metadata_correlation_id,
                                  metadata_causation_id, tags::text AS tags, origin_kind, origin_source_content,
                                  origin_source_context, origin_command_id IS NOT NULL AS has_command
                           FROM bc_banking.events WHERE sequence > ? AND sequence <= ? ORDER BY sequence"
                          start end])]
    (let [text (fn [v] (some-> v (unmark unique token-roles)))]
      (mask {"type" (:event_type_name row)
             "payload" (json/read-str (text (:payload row)))
             "clientId" (text (:metadata_client_id row))
             "correlationId" (text (:metadata_correlation_id row))
             "causationId" (text (:metadata_causation_id row))
             "tags" (json/read-str (text (:tags row)))
             "origin" [(:origin_kind row) (text (:origin_source_content row)) (text (:origin_source_context row))
                       (:has_command row)]}))))

(defn- parked
  "The parked deliveries a run reported."
  [ds unique token-roles]
  (->> (db/query ds ["SELECT source, kind, identifier, access_token_id, target_bounded_context, target_command_type,
                             request_json::text AS request, error, attempt_count, first_failed_at, tags::text AS tags
                      FROM bc_banking.parked_deliveries WHERE identifier LIKE ? OR request_json::text LIKE ?"
                     (str "%" unique "%") (str "%" unique "%")])
       (map (fn [row]
              (let [text (fn [v] (some-> v (unmark unique token-roles)))]
                (mask {"source" (:source row) "kind" (:kind row) "identifier" (text (:identifier row))
                       "token" (text (:access_token_id row))
                       "target" [(:target_bounded_context row) (:target_command_type row)]
                       "request" (json/read-str (text (:request row)))
                       "error" (text (:error row)) "attempts" (:attempt_count row)
                       "firstFailedAt" (str (db/->instant (:first_failed_at row)))
                       "tags" (json/read-str (text (:tags row)))}))))
       (sort-by #(get % "identifier"))
       vec))

(defn- cursors
  "Each reader's cursor: its mode, whether it is checked out, and where it
  stands, as the index of that event among the run's (`:before` for one
  still at the run's start)."
  [ds tokens sequences]
  (into (sorted-map)
        (for [[role token] tokens
              :when (str/starts-with? role "reader")
              :let [row (db/query-one ds ["SELECT ack_mode, sequence, checked_out_at IS NOT NULL AS out
                                           FROM bc_banking.read_cursors WHERE token_id = ?" (:id token)])]]
          [role (when row
                  [(:ack_mode row) (:out row)
                   (let [i (.indexOf ^java.util.List sequences (:sequence row))]
                     (if (neg? i) :before i))])])))

(defn- probe-run!
  "One run of the probe against `base`: what it printed and what it stored."
  [app probe base unique]
  (let [ds (:ds app)
        start (skilj/latest-sequence app "banking")
        tokens (tokens! app start)
        token-roles (into {} (map (fn [[role t]] [(:id t) role])) tokens)
        lines (probe! probe base unique (update-vals tokens :credential))
        end (skilj/latest-sequence app "banking")
        sequences (mapv :sequence (db/query ds ["SELECT sequence FROM bc_banking.events
                                                 WHERE sequence > ? AND sequence <= ? ORDER BY sequence" start end]))]
    {:steps (vec (for [line lines]
                   (let [{:strs [step result]} (json/read-str (unmark line unique token-roles))]
                     [step (mask result)])))
     :events (vec (events ds start end unique token-roles))
     :parked (parked ds unique token-roles)
     :cursors (cursors ds tokens sequences)}))

(defn- first-difference
  "The path to the first place `a` and `b` differ, and the two values there."
  [a b path]
  (cond
    (= a b) nil
    (and (map? a) (map? b))
    (or (some (fn [k] (first-difference (get a k) (get b k) (conj path k)))
              (sort-by str (distinct (concat (keys a) (keys b)))))
        [path a b])
    (and (sequential? a) (sequential? b) (= (count a) (count b)))
    (or (some (fn [i] (first-difference (nth a i) (nth b i) (conj path i))) (range (count a)))
        [path a b])
    :else [path a b]))

(defn- clip [x] (let [s (pr-str x)] (subs s 0 (min 600 (count s)))))

(defn- report
  "Prints one comparison; true when the two are the same."
  [label rust clj]
  (let [same? (= rust clj)]
    (println (if same? "  same " "  DIFF ") label)
    (when-not same?
      (let [[path a b] (first-difference rust clj [])]
        (println "    at" (pr-str path))
        (println "    rust:   " (clip a))
        (println "    clojure:" (clip b))))
    same?))

(defn -main [url rust-base probe]
  (let [app (skilj/start! {:database-url url :client-id "bridge-conformance" :background? false
                           :contexts {"banking" context}})
        server (skilj/start-rest-server! app {:host "127.0.0.1"})
        clj-base (str "http://127.0.0.1:" (:port server))
        ;; A first event, so each run's readers start at a sequence.
        _ (skilj/submit! app "banking" "DepositMoney" {:account_id "seed" :amount 1})
        rust (probe-run! app probe rust-base (:rust uniques))
        clj (probe-run! app probe clj-base (:clj uniques))
        verbose? (System/getenv "BRIDGE_VERBOSE")
        _ (when verbose?
            (doseq [[step result] (:steps rust)] (println "rust" step "->" (clip result))))
        steps (if (= (map first (:steps rust)) (map first (:steps clj)))
                (mapv (fn [[step a] [_ b]] (report step a b)) (:steps rust) (:steps clj))
                [(report "the steps" (map first (:steps rust)) (map first (:steps clj)))])
        stored [(report (str "events stored (" (count (:events rust)) ")") (:events rust) (:events clj))
                (report (str "parked deliveries (" (count (:parked rust)) ")") (:parked rust) (:parked clj))
                (report "read cursors" (:cursors rust) (:cursors clj))]
        failures (count (remove true? (concat steps stored)))]
    (when verbose?
      (doseq [e (:events rust)] (println "rust event" (clip e)))
      (doseq [p (:parked rust)] (println "rust parked" (clip p)))
      (println "rust cursors" (:cursors rust)))
    (println (count steps) "steps and" (count stored) "stores compared," failures "differ")
    ((:stop server))
    (skilj/stop! app)
    (System/exit (if (zero? failures) 0 1))))
