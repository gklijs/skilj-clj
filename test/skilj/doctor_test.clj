(ns skilj.doctor-test
  "skilj.doctor, after skilj's skilj/tests/doctor.rs: every breakage start!
  refuses is reported with the code start! refuses it with, every problem
  once, and against a real Postgres (see skilj.integration-test) what only a
  database shows - a stored type a declaration breaks, one a newer version
  keeps, an archived context, stored blind tags and data keys, an outdated
  schema - and that nothing is written."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc]
            [skilj.agent :as agent]
            [skilj.blind :as blind]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.doctor :as doctor]
            [skilj.encryption :as enc]
            [skilj.graphql-test :as gt]
            [skilj.json :as json]
            [skilj.preflight :as preflight]
            [wallet.core :as wallet])
  (:import (java.io StringWriter)
           (java.time Duration)))

;; --- declarations -------------------------------------------------------------------

(defn- schema [& fields]
  (json/write-str {"type" "object"
                   "properties" (into {} (map (fn [f] [f {"type" (if (= "amount" f) "integer" "string")}])) fields)
                   "required" [(first fields)]}))

(def ^:private person (schema "person_id" "email" "name" "note" "company" "file" "owner"))

(defn- event-type [& {:as more}]
  (merge {:name "Joined" :schema person :tag-mappings [{:key "person" :field "person_id"}]} more))

(defn- command-type [& {:as more}]
  (merge {:name "Join" :schema person :tag-mappings [{:key "person" :field "person_id"}]
          :decide (fn [p _ _] (skilj/accept (skilj/event "Joined" p)))}
         more))

(defn- people [& {:keys [event-types command-types] :as more}]
  (merge {:event-types (or event-types [(event-type)]) :command-types (or command-types [(command-type)])}
         (dissoc more :event-types :command-types)))

(def ^:private key-1 (apply str (repeat 64 "1")))

(def ^:private email-blind {:tag-key "email" :normalize blind/email :normalizer-version 1 :erasure :keep})

(defn- with-blind-email [definition & {:keys [erasure]}]
  (assoc definition :blind-tags [(cond-> email-blind erasure (assoc :erasure erasure))]))

(def ^:private breakages
  "`[name code config]`: each something start! refuses before it registers
  anything, or registering, with that code."
  [["BlindTag without key" "blind_index_key_missing"
    {:contexts {"people" (with-blind-email (people :event-types [(event-type :tag-mappings [{:key "email" :field "email" :blind true}])]))}}]
   ["previous keys without a key" "blind_index_key_missing"
    {:contexts {"people" (people)} :previous-blind-index-keys [key-1]}]
   ["zero every" "invalid_master_key_configuration"
    {:contexts {"people" (people)} :master-key-rotation {:every Duration/ZERO}}]
   ["legacy key without a key provider" "invalid_master_key_configuration"
    {:contexts {"people" (people)} :legacy-encryption-master-key key-1}]
   ["blind mapping undeclared" "blind_tag_not_declared"
    {:contexts {"people" (people :event-types [(event-type :tag-mappings [{:key "email" :field "email" :blind true}])])}
     :blind-index-key key-1}]
   ["declared key mapped plainly" "blind_tag_mismatch"
    {:contexts {"people" (with-blind-email (people :event-types [(event-type :tag-mappings [{:key "email" :field "email"}])]))}
     :blind-index-key key-1}]
   ["subject_tag not mapped" "blind_subject_tag_missing"
    {:contexts {"people" (with-blind-email (people :event-types [(event-type :tag-mappings [{:key "email" :field "email" :blind true}])])
                                           :erasure {:subject-key "person" :subject-tag "person"})}
     :blind-index-key key-1}]
   ["subject_tag blind" "blind_subject_tag_is_blind"
    {:contexts {"people" (assoc (people) :blind-tags [(assoc email-blind :erasure {:subject-key "p" :subject-tag "who"})
                                                      (assoc email-blind :tag-key "who")])}
     :blind-index-key key-1}]
   ["owned type with unowned retractions" "retraction_conflict"
    {:contexts {"people" (people :event-types [(event-type :owner-tag-key "person")] :retractions true)}}]
   ["nothing() not alone" "invalid_consistency_query"
    {:contexts {"people" (people :command-types [(command-type :consistency-query [(skilj/nothing)
                                                                                  {:event-types ["Joined"]}])])}}]
   ["nothing() with latest" "invalid_consistency_query"
    {:contexts {"people" (people :command-types [(command-type :consistency-query [(assoc (skilj/nothing) :latest 1)])])}}]
   ["latest 0" "invalid_consistency_query"
    {:contexts {"people" (people :command-types [(command-type :consistency-query [{:event-types ["Joined"] :latest 0}])])}}]
   ["query names an undeclared event type" "invalid_consistency_query"
    {:contexts {"people" (people :command-types [(command-type :consistency-query [{:event-types ["Left"]}])])}}]
   ["query mapping not a tag of the command" "invalid_consistency_query"
    {:contexts {"people" (people :command-types [(command-type :consistency-query
                                                               [{:tag-mappings [{:key "mail" :field "email"}]}])])}}]
   ["invalid federation options" "invalid_federation_options"
    {:contexts {"people" (people)} :graphql-federation {:prefix "9lives"}}]
   ["agent endpoint url" "agent_endpoint_url_invalid"
    {:contexts {"people" (people)} :agent-endpoint {:url "ftp://example.com/mcp"} :identity-provider {}}]
   ["agent endpoint without identity provider" "agent_endpoint_needs_identity_provider"
    {:contexts {"people" (people)} :agent-endpoint {:url "https://example.com/v1/mcp"}}]
   ["agent tool refused" "agent_tool_refused"
    {:contexts {"people" (people :command-types [(command-type :name (apply str (repeat 70 "J")) :agent-callable true)])}}]
   ["two declarations under one name" "duplicate_registration"
    {:contexts {"people" (people :event-types [(event-type) (event-type :schema (schema "person_id"))])}}]
   ["blob: reserved subject" "invalid_blob_field"
    {:contexts {"people" (people :event-types [(event-type :blob-fields [{:field "file" :subject-key "secret" :subject-field "person_id"}])])}}]
   ["blob: duplicate path" "invalid_blob_field"
    {:contexts {"people" (people :event-types [(event-type :blob-fields [{:field "file"} {:field "file"}])])}}]
   ["blob: half a subject" "invalid_blob_field"
    {:contexts {"people" (people :command-types [(command-type :blob-fields [{:field "file" :subject-key "person"}])])}}]
   ["blob: missing subject field" "invalid_blob_field"
    {:contexts {"people" (people :event-types [(event-type :blob-fields [{:field "file" :subject-key "person" :subject-field "nope"}])])}}]
   ["blob: sensitive overlap" "invalid_blob_field"
    {:contexts {"people" (people :event-types [(event-type :blob-fields [{:field "name"}]
                                                           :sensitive-fields [{:field "name" :subject-key "person" :subject-field "person_id"}])])}}]
   ["invalid schema" "invalid_schema"
    {:contexts {"people" (people :event-types [(event-type :schema "{\"type\":\"objekt\"}" :tag-mappings [])])}}]
   ["invalid schema, command" "invalid_schema"
    {:contexts {"people" (people :command-types [(command-type :schema "{\"type\":\"objekt\"}" :tag-mappings [])])}}]
   ["reserved event type name" "reserved_event_type_name"
    {:contexts {"people" (people :event-types [(event-type :name "EventRetracted")])}}]
   ["invalid tag mapping" "invalid_tag_mapping"
    {:contexts {"people" (people :event-types [(event-type :tag-mappings [{:key "person" :field "nobody"}])])}}]
   ["invalid tag mapping, command" "invalid_tag_mapping"
    {:contexts {"people" (people :command-types [(command-type :tag-mappings [{:key "person" :field "nobody"}])])}}]
   ["invalid owner tag key" "invalid_owner_tag_key"
    {:contexts {"people" (people :event-types [(event-type :owner-tag-key "tenant")])}}]
   ["invalid sensitive field" "invalid_sensitive_field"
    {:contexts {"people" (people :event-types [(event-type :sensitive-fields [{:field "nope" :subject-key "person" :subject-field "person_id"}])])}}]
   ["reserved subject key" "subject_key_reserved"
    {:contexts {"people" (people :command-types [(command-type :sensitive-fields [{:field "name" :subject-key "secret" :subject-field "person_id"}])])}}]
   ["sensitive subject aliased" "sensitive_field_subject_alias"
    {:contexts {"people" (people :event-types [(event-type :sensitive-fields [{:field "name" :subject-key "person" :subject-field "name"}])])}}]
   ["invalid private field" "invalid_private_field"
    {:contexts {"people" (people :event-types [(event-type :private-fields [{:field "nope" :kind :own}])])}}]
   ["sensitive field tagged" "sensitive_field_tag_overlap"
    {:contexts {"people" (people :event-types [(event-type :tag-mappings [{:key "person" :field "person_id"} {:key "name" :field "name"}]
                                                           :sensitive-fields [{:field "name" :subject-key "person" :subject-field "person_id"}])])}}]
   ["private field tagged" "private_field_overlap"
    {:contexts {"people" (people :event-types [(event-type :private-fields [{:field "person_id" :kind :own}])])}}]
   ["private field sensitive" "private_field_overlap"
    {:contexts {"people" (people :event-types [(event-type :private-fields [{:field "name" :kind :own}]
                                                           :sensitive-fields [{:field "name" :subject-key "person" :subject-field "person_id"}])])}}]
   ["no missed-occurrence policy" "missing_schedule_or_policy"
    {:contexts {"people" (people :event-types [(event-type :schedule "0 0 * * * *" :scheduled-payload (constantly {:person_id "x"}))])}}]
   ["blind owner key" "invalid_blind_tag_mapping"
    {:contexts {"people" (with-blind-email (people :event-types [(event-type :tag-mappings [{:key "email" :field "email" :blind true}]
                                                                             :owner-tag-key "email")]))}
     :blind-index-key key-1}]
   ["blind mapping on a scheduled type" "invalid_blind_tag_mapping"
    {:contexts {"people" (with-blind-email (people :event-types [(event-type :tag-mappings [{:key "email" :field "email" :blind true}]
                                                                             :schedule "0 0 * * * *" :missed-occurrence-policy :skip
                                                                             :scheduled-payload (constantly {:person_id "x"}))]))}
     :blind-index-key key-1}]
   ["approval deadline 0" "invalid_approval_policy"
    {:contexts {"people" (people :command-types [(command-type :requires-approval true :approval-deadline-seconds 0)])}}]
   ["approval deadline over the cap" "invalid_approval_policy"
    {:contexts {"people" (people :command-types [(command-type :requires-approval true :approval-deadline-seconds 100000000001)])}}]
   ["projection: invalid schema" "invalid_schema"
    {:contexts {"people" (people :projections [{:name "Count" :schema "{\"type\":\"objekt\"}" :consumes #{"Joined"}
                                                :initial {} :project (fn [s _] s)}])}}]
   ["projection: invalid capability" "invalid_capability_name"
    {:contexts {"people" (people :projections [{:name "Count" :schema (schema "n") :consumes #{"Joined"} :initial {}
                                                :requires-capability "Not A Name" :project (fn [s _] s)}])}}]])

(defn- codes [report severity]
  (set (keep #(when (= severity (:severity %)) (:code %)) (:findings report))))

(defn- start-error [config]
  (try (skilj/stop! (skilj/start! (merge {:background? false} config))) nil
       (catch clojure.lang.ExceptionInfo e (some-> (:skilj/error (ex-data e)) name (str/replace "-" "_")))))

(deftest every-breakage-start-refuses-doctor-reports-with-its-code
  (doseq [[n code config] breakages]
    (let [report (doctor/doctor config {:check-database? false})]
      (is (contains? (codes report :error) code) (str n ":\n" (doctor/report-text report)))
      (is (doctor/has-errors? report) n)))
  (gt/fresh-database
   (fn []
     (doseq [[n code config] breakages]
       (is (= code (start-error (assoc config :database-url gt/*url*))) (str n ": start! refuses it alike"))))))

(deftest agent-endpoint-url-hardening-refused-by-doctor-and-start
  (let [urls ["https://x.example:0/v1/mcp"
              "https://x.example:65536/v1/mcp"
              "https://[:::]/v1/mcp"
              "https://[0:0:0:0:0:0:0:1]/v1/mcp"
              "https://127.1/v1/mcp"
              "https://0177.0.0.1/v1/mcp"
              "https://x\"y.example/v1/mcp"
              "https://x\uff02y.example/v1/mcp"]
        cfg (fn [url] {:contexts {"people" (people)} :agent-endpoint {:url url} :identity-provider {}})]
    (doseq [url urls]
      (let [report (doctor/doctor (cfg url) {:check-database? false})]
        (is (contains? (codes report :error) "agent_endpoint_url_invalid")
            (str (pr-str url) ":\n" (doctor/report-text report)))
        (is (doctor/has-errors? report) (pr-str url))
        (is (= [:agent-endpoint-url-invalid]
               (mapv :code (agent/endpoint-refusals {:url url} {})))
            (pr-str url))))
    (gt/fresh-database
     (fn []
       (doseq [url urls]
         (is (= "agent_endpoint_url_invalid"
                (start-error (assoc (cfg url) :database-url gt/*url*)))
             (str (pr-str url) ": start! refuses it alike")))))))

(deftest every-problem-is-reported-in-one-run-each-once
  (let [report (doctor/doctor
                {:contexts {"people" (people :event-types [(event-type :name "BadTag" :tag-mappings [{:key "person" :field "nobody"}])
                                                           (event-type :name "BadOwner" :owner-tag-key "tenant")
                                                           (event-type :name "EventDoubted")
                                                           (event-type :name "TwoBadBlobs" :blob-fields [{:field "nope"} {:field "file" :subject-key "x"}])
                                                           (event-type :name "BlobTwoRules" :blob-fields [{:field "nope" :subject-key "person"
                                                                                                          :subject-field "neither"}])
                                                           (event-type :name "ThreeProblems" :schema "{\"type\":\"objekt\"}" :tag-mappings []
                                                                       :owner-tag-key "tenant" :schedule "0 0 * * * *"
                                                                       :scheduled-payload (constantly {}))]
                                             :command-types [(command-type :name "QueryTwice"
                                                                           :consistency-query [{:event-types ["Left" "Gone"]}])]
                                             :projections [{:name "BadCapability" :schema (schema "n") :consumes #{"BadTag"}
                                                            :initial {} :requires-capability "BAD" :project (fn [s _] s)}])}}
                {:check-database? false})
        named (fn [name code] (count (filter #(and (= name (:name %)) (= code (:code %))) (:findings report))))]
    (is (apply distinct? (map #'doctor/finding-text (:findings report))) (doctor/report-text report))
    (doseq [code ["invalid_tag_mapping" "invalid_owner_tag_key" "reserved_event_type_name" "invalid_capability_name"]]
      (is (contains? (codes report :error) code) code))
    (is (= 2 (named "QueryTwice" "invalid_consistency_query")) "two problems of one code in one query")
    (is (= 2 (named "TwoBadBlobs" "invalid_blob_field")) "two bad blob fields")
    (is (= 2 (named "BlobTwoRules" "invalid_blob_field")) "two rules one blob field breaks")
    (is (= ["invalid_schema" "invalid_owner_tag_key" "missing_schedule_or_policy"]
           (map :code (filter #(= "ThreeProblems" (:name %)) (:findings report))))
        "an invalid schema, an owner key it doesn't map and a schedule without a policy")
    (is (= :not-checked (:database report)))
    (testing "a finding says where it is, and what to change"
      (let [f (first (filter #(= "BadTag" (:name %)) (:findings report)))]
        (is (= {:severity :error :code "invalid_tag_mapping" :bounded-context "people" :kind "event_type" :name "BadTag"
                :fields ["nobody"]
                :message "event type BadTag in bounded context people: this tag mapping names a field the schema doesn't declare"}
               (dissoc f :hint :guide)))
        (is (string? (:hint f)))
        (is (str/starts-with? (:guide f) "skilj"))))))

(deftest warnings-leave-the-exit-status-zero
  (let [report (doctor/doctor {:contexts {"people" (people :command-types [(command-type :tag-mappings [])
                                                                           (command-type :name "Tag" :tag-mappings [{:key "nobody" :field "name"}])
                                                                           (command-type :name "Secret"
                                                                                         :sensitive-fields [{:field "name" :subject-key "person"
                                                                                                             :subject-field "person_id"}])])}}
                              {:check-database? false})]
    (is (= #{"command_reads_nothing" "command_tag_unmatched" "encryption_master_key_not_configured"} (codes report :warning))
        (doctor/report-text report))
    (is (not (doctor/has-errors? report)))
    (is (= ["nobody"] (:fields (first (filter #(= "command_tag_unmatched" (:code %)) (:findings report))))))
    (testing "and an event type another application registered isn't one"
      (let [report (doctor/doctor {:contexts {"people" (people :projections [{:name "Count" :schema (schema "n")
                                                                             :consumes #{"Left"} :initial {}
                                                                             :project (fn [s _] s)}])}}
                                  {:check-database? false})]
        (is (= #{"not_checked"} (codes report :info)))
        (is (empty? (codes report :error)))))))

(deftest the-report-reads-as-text-and-json
  (let [report (doctor/doctor {:contexts {"people" (people :event-types [(event-type :tag-mappings [{:key "person" :field "nobody"}])])}}
                              {:check-database? false})
        text (doctor/report-text report)
        parsed (json/read-str (doctor/report-json report))]
    (is (str/starts-with? text (str "error[invalid_tag_mapping] people: event_type Joined (nobody): event type Joined in"
                                    " bounded context people: this tag mapping names a field the schema doesn't declare\n"
                                    "  hint: ")))
    (is (str/ends-with? text "doctor: 1 error(s), 0 warning(s), 1 note(s); database not checked"))
    (let [json-text (doctor/report-json report)
          in-order? (fn [ks] (apply < (map #(str/index-of json-text (str "\"" % "\": ")) ks)))]
      (is (in-order? ["version" "database" "findings" "preflight"]) "the fields in skilj's order")
      (is (in-order? ["severity" "code" "bounded_context" "kind" "name" "fields" "message" "hint" "guide"])))
    (is (= {"version" 1 "database" "not_checked" "preflight" nil} (dissoc parsed "findings")))
    (is (str/includes? (doctor/report-json report) "\n  \"findings\": [\n    {\n      \"severity\": \"error\","))))

;; --- the command line ----------------------------------------------------------------

(defn- run [args config env]
  (let [out (StringWriter.) err (StringWriter.)]
    [(doctor/run args config {:env #(get env %) :out out :err err}) (str out) (str err)]))

(deftest the-runner-answers-zero-one-or-two
  (let [broken {:contexts {"people" (people :event-types [(event-type :tag-mappings [{:key "person" :field "nobody"}])])}}
        fine {:contexts {"wallet" wallet/context}}]
    (let [[status out] (run [] fine {})]
      (is (= 0 status))
      (is (str/starts-with? out (str "info[not_checked]: DATABASE_URL is not set: only the checks that need no database"
                                     " ran; with the server stopped, `--local` checks local mode's data\n"))
          out))
    (is (= 1 (first (run [] broken {}))))
    (let [[status out] (run ["--format" "json"] broken {})]
      (is (= 1 status))
      (is (= "not_checked" (get (json/read-str out) "database"))))
    (is (= 1 (first (run ["--format=json"] broken {}))))
    (is (= 0 (first (run ["--help"] broken {}))))
    (doseq [args [["--format"] ["--format" "yaml"] ["--colour"]]]
      (let [[status _ err] (run args fine {})]
        (is (= 2 status) (pr-str args))
        (is (str/starts-with? err "doctor: ") err)))
    (let [[status _ err] (run ["--local"] fine {"DATABASE_URL" "postgres://u@127.0.0.1:1/x"})]
      (is (= 2 status))
      (is (str/starts-with? err "doctor: --local checks local mode's data; unset DATABASE_URL, or leave out --local") err))
    (testing "--local with no local data: nothing stored to check, and nothing created"
      (let [missing (str (System/getProperty "java.io.tmpdir") "/skilj-doctor-no-local-data-" (random-uuid))
            [status out] (run ["--local"] fine {"SKILJ_LOCAL_DATA_DIR" missing})]
        (is (= 0 status) out)
        (is (str/starts-with? out (str "info[not_checked]: no local data at " missing " yet")) out)
        (is (not (.exists (java.io.File. missing))))))
    (testing "a local mode setting it would refuse"
      (let [[status out] (run [] fine {"SKILJ_LOCAL_PORT" "x"})]
        (is (= 1 status) out)
        (is (str/starts-with? out "error[local_postgres_failed]: local mode's settings: local Postgres: SKILJ_LOCAL_PORT=\"x\" is not valid\n") out)))
    (testing "a database it can't reach, its password kept out"
      (let [[status out] (run [] fine {"DATABASE_URL" "postgres://u:not-a-real-password@127.0.0.1:1/x"})]
        (is (= 1 status))
        (is (str/includes? out "error[database_error]: could not connect to the database") out)
        (is (not (str/includes? out "not-a-real-password")) out)))))

;; --- against a database --------------------------------------------------------------

(defmacro ^:private with-database [& body]
  `(gt/fresh-database (fn [] ~@body)))

(defn- url-string
  "The fresh database as a postgres:// URL."
  []
  (let [{:keys [jdbc-url username password]} gt/*url*]
    (str "postgres://" username ":" password "@" (subs jdbc-url (count "jdbc:postgresql://")))))

(defn- start! [contexts & {:as more}]
  (skilj/start! (merge {:database-url gt/*url* :contexts contexts :background? false} more)))

(defn- online [contexts & {:as more}]
  (doctor/doctor (merge {:database-url gt/*url* :contexts contexts} more)))

(defn- with-code [report code] (filter #(= code (:code %)) (:findings report)))

(defn- preflight-of
  "The report's preflight as verdict, refusals and summary."
  [report]
  (when-let [p (:preflight report)]
    {:verdict (:verdict p) :refusals (:refusals p) :summary (preflight/summary p)}))

(deftest a-database-nothing-started-on-is-clean-with-the-upgrade-pending
  (with-database
    (let [report (online {"wallet" wallet/context})]
      (is (= :checked (:database report)))
      (is (not (doctor/has-errors? report)) (doctor/report-text report))
      (is (seq (with-code report "schema_upgrade_pending")))
      (is (= :upgrade-needed (get-in report [:preflight :verdict]))))
    (skilj/stop! (start! {"wallet" wallet/context}))
    (let [report (online {"wallet" wallet/context})]
      (is (empty? (:findings report)) (doctor/report-text report))
      (is (= {:verdict :up-to-date :refusals [] :summary "nothing"} (preflight-of report))))))

(deftest what-is-stored-refuses-alike
  (with-database
    (skilj/stop! (start! {"people" (people)}))
    (let [narrowed (people :event-types [(event-type :schema (json/write-str {"type" "object"
                                                                              "properties" {"person_id" {"type" "integer"}
                                                                                            "email" {"type" "string"}
                                                                                            "extra" {"type" "string"}}
                                                                              "required" ["person_id" "email" "extra"]})
                                                     :tag-mappings [{:key "who" :field "person_id"}])])
          report (online {"people" narrowed})
          incompatible (with-code report "schema_incompatible")]
      (is (= [["company"] ["email"] ["file"] ["name"] ["note"] ["owner"] ["person_id"] ["extra"]]
             (map :fields incompatible))
          "every incompatibility, the stored schema's fields first")
      (is (str/ends-with? (:message (first (filter #(= ["person_id"] (:fields %)) incompatible))) ": field person_id: type changed"))
      (is (some #(= ["email"] (:fields %)) incompatible) "became required")
      (is (= ["person"] (:fields (first (with-code report "tag_mapping_key_dropped")))))
      (is (= "schema_incompatible" (start-error {:database-url gt/*url* :contexts {"people" narrowed}}))
          "start! refuses it with the first"))))

(deftest an-older-registration-is-kept-not-refused
  (with-database
    (skilj/stop! (start! {"people" (people)} :application-version 2))
    (testing "an older application version"
      (let [report (online {"people" (people :event-types [(event-type :schema (schema "person_id"))])} :application-version 1)]
        (is (= [["people" "event_type" "Joined"] ["people" "command_type" "Join"]]
               (map (juxt :bounded-context :kind :name) (with-code report "registration_kept_newer"))))
        (is (not (doctor/has-errors? report)) (doctor/report-text report))))
    (testing "a declaration the stored one is a newer shape of"
      (let [report (online {"people" (people :event-types [(event-type :schema (schema "person_id" "email"))])})]
        (is (= ["Joined"] (map :name (with-code report "registration_kept_newer"))) (doctor/report-text report))
        (is (not (doctor/has-errors? report)))))))

(deftest a-kept-protection-is-checked-with-the-new-declaration
  (with-database
    (skilj/stop! (start! {"people" (people :event-types [(event-type :sensitive-fields [{:field "name" :subject-key "person"
                                                                                       :subject-field "person_id"}])])}
                         :key-provider (enc/in-memory-provider)))
    (let [lacking (people :event-types [(event-type :tag-mappings [{:key "person" :field "person_id"} {:key "name" :field "name"}])])
          report (online {"people" lacking})]
      (is (= ["name"] (:fields (first (with-code report "sensitive_field_tag_overlap"))))
          "the stored sensitive field is kept, so the new tag mapping overlaps it")
      (is (= "sensitive_field_tag_overlap" (start-error {:database-url gt/*url* :contexts {"people" lacking}}))))))

(deftest an-archived-bounded-context-refuses-what-startup-would-register
  (with-database
    (let [app (start! {"people" (people)})]
      (db/execute! (:ds app) ["UPDATE bounded_contexts SET status = 'archived' WHERE name = 'people'"])
      (skilj/stop! app))
    (let [report (online {"people" (people :event-types [(event-type :tag-mappings [{:key "person" :field "nobody"}])])})]
      (is (= [["event_type" "Joined"] ["command_type" "Join"]]
             (map (juxt :kind :name) (with-code report "bounded_context_archived"))))
      (is (seq (with-code report "invalid_tag_mapping")) "and the type's own problems"))
    (is (= "bounded_context_archived" (start-error {:database-url gt/*url* :contexts {"people" (people)}})))))

(deftest a-projection-over-an-event-type-nothing-registers-is-skipped
  (with-database
    (skilj/stop! (start! {"people" (people)}))
    (let [ghost {:name "Ghost" :schema (schema "n") :consumes #{"Left"} :initial {} :project (fn [s _] s)}
          report (online {"people" (people :projections [ghost])})]
      (is (= [["Ghost" ["Left"]]] (map (juxt :name :fields) (with-code report "skipped_no_access"))) (doctor/report-text report))
      (let [app (start! {"people" (people :projections [ghost])})]
        (try (is (empty? (db/query (:ds app) ["SELECT 1 FROM bc_people.projections WHERE name = 'Ghost'"])) "and start! skips it")
             (finally (skilj/stop! app)))))))

(deftest blind-tags-against-what-is-stored
  (with-database
    (let [crm (fn [& {:keys [plain?]}]
                (with-blind-email (people :event-types [(event-type :tag-mappings [{:key "person" :field "person_id"}
                                                                                   {:key "email" :field "email" :blind (not plain?)}])])))]
      (testing "a blind tag a stored type maps in the clear"
        (skilj/stop! (start! {"people" (assoc (people :event-types [(event-type :tag-mappings [{:key "person" :field "person_id"}
                                                                                               {:key "email" :field "email"}])])
                                              :command-types [])}))
        (let [report (online {"people" (assoc (crm) :command-types [])} :blind-index-key key-1)]
          (is (= ["email"] (:fields (first (with-code report "blind_tag_key_in_use")))) (doctor/report-text report))))
      (testing "the stored blind tags against another key"
        (with-database
          (skilj/stop! (start! {"people" (crm)} :blind-index-key key-1))
          (let [report (online {"people" (crm)} :blind-index-key (apply str (repeat 64 "2")))]
            (is (= [["people" "blind_tag" "email"]]
                   (map (juxt :bounded-context :kind :name) (with-code report "blind_index_key_changed")))
                (doctor/report-text report))))))))

(deftest stored-data-keys-are-checked-against-the-key-provider
  (with-database
    (let [dir (doto (java.io.File/createTempFile "skilj-doctor-keys" "") (.delete) (.mkdirs))
          path (str dir "/master.json")
          secret (people :event-types [(event-type :sensitive-fields [{:field "name" :subject-key "person" :subject-field "person_id"}])]
                         :command-types [(command-type :sensitive-fields [{:field "name" :subject-key "person" :subject-field "person_id"}])])
          app (start! {"people" secret} :key-provider (enc/key-file-provider path))]
      (try (skilj/submit! app "people" "Join" {:person_id "p1" :name "Ada"})
           (finally (skilj/stop! app)))
      (is (empty? (:findings (online {"people" secret} :key-provider (enc/key-file-provider path)))))
      (.delete (java.io.File. path))
      (let [report (online {"people" secret} :key-provider (enc/key-file-provider path))]
        (is (= ["people"] (map :bounded-context (with-code report "encryption_key_material_changed"))) (doctor/report-text report))))))

(deftest the-preflight-reports-what-startup-refuses
  (with-database
    (skilj/stop! (start! {"wallet" wallet/context}))
    (let [ds (db/datasource gt/*url*)]
      (try
        (db/execute! ds ["ALTER TABLE bc_wallet.projection_partition_progress DROP COLUMN partition_count"])
        (db/execute! ds ["UPDATE skilj_schema_compatibility SET level = 99, min_compatible_level = 99"])
        (let [report (online {"wallet" wallet/context})]
          (is (= :refused (get-in report [:preflight :verdict])))
          (is (= ["schema_too_new"] (map :code (get-in report [:preflight :refusals]))))
          (is (= "refused: schema_too_new; 1 bounded context(s) to patch: wallet" (:summary (preflight-of report))))
          (is (= ["column projection_partition_progress.partition_count integer null"]
                 (:missing (first (filter #(= "wallet" (:name %)) (get-in report [:preflight :bounded-contexts]))))))
          (is (str/starts-with? (:message (first (with-code report "schema_too_new"))) "preflight: the database was upgraded by"))
          (is (= "schema_too_new" (start-error {:database-url gt/*url* :contexts {"wallet" wallet/context}}))))
        (finally (db/close-datasource ds))))))

(deftest startup-sets-the-blob-storage-the-preflight-reports
  ;; skilj's blob_bytes_external_storage_patch_preflight_and_no_rewrite
  ;; (docs/architecture.md §279).
  (with-database
    (skilj/stop! (start! {"wallet" wallet/context}))
    (let [ds (db/datasource gt/*url*)
          storage #(:s (db/query-one ds ["SELECT attstorage::text AS s FROM pg_attribute
                                          WHERE attrelid = 'bc_wallet.blob_bytes'::regclass AND attname = 'bytes'"]))
          files #(db/query-one ds ["SELECT c.relfilenode AS table_file, t.relfilenode AS toast_file FROM pg_class c
                                    JOIN pg_class t ON t.oid = c.reltoastrelid WHERE c.oid = 'bc_wallet.blob_bytes'::regclass"])
          old-row #(db/query-one ds ["SELECT octet_length(bytes) AS n, pg_column_compression(bytes) AS compression
                                      FROM bc_wallet.blob_bytes WHERE storage_key = 'old'"])]
      (try
        (is (= "e" (storage)) "a new context's, as skilj provisions it")
        (db/execute! ds ["ALTER TABLE bc_wallet.blob_bytes ALTER COLUMN bytes SET STORAGE EXTENDED"])
        (db/execute! ds ["INSERT INTO bc_wallet.blob_bytes (storage_key, bytes)
                          VALUES ('old', convert_to(repeat('skilj ', 10000), 'UTF8'))"])
        (is (some? (:compression (old-row))) "a row stored before is compressed")
        (let [report (online {"wallet" wallet/context})]
          (is (= {:verdict :upgrade-needed :refusals [] :summary "1 bounded context(s) to patch: wallet"}
                 (preflight-of report)))
          (is (= ["schema_upgrade_pending"] (map :code (:findings report))) (doctor/report-text report)))
        (is (= "x" (storage)) "the doctor changes nothing")
        (let [before (files)]
          (skilj/stop! (start! {"wallet" wallet/context}))
          (is (= "e" (storage)))
          (is (= before (files)) "the table isn't rewritten")
          (is (= {:n 60000} (select-keys (old-row) [:n])) "and the row stored before still reads")
          (is (some? (:compression (old-row))) "as it was stored"))
        (is (= {:verdict :up-to-date :refusals [] :summary "nothing"} (preflight-of (online {"wallet" wallet/context}))))
        (finally (db/close-datasource ds))))))

(deftest doctor-writes-nothing
  (with-database
    (skilj/stop! (start! {"wallet" wallet/context}))
    (let [ds (db/datasource gt/*url*)
          state #(db/query ds ["SELECT relname, n_tup_ins + n_tup_upd + n_tup_del AS writes FROM pg_stat_user_tables
                                ORDER BY schemaname, relname"])]
      (try
        (Thread/sleep 600)
        (let [before (state)]
          (online {"wallet" wallet/context "elsewhere" wallet/context}
                  :key-provider (enc/in-memory-provider) :blind-index-key key-1)
          (Thread/sleep 600)
          (is (= before (state)) "no table was written")
          (is (empty? (db/query ds ["SELECT 1 FROM bounded_contexts WHERE name = 'elsewhere'"])) "nor a context created"))
        (finally (db/close-datasource ds))))))

(deftest the-runner-checks-the-database-it-names
  (with-database
    (skilj/stop! (start! {"wallet" wallet/context}))
    (let [[status out] (run [] {:contexts {"wallet" wallet/context}} {"DATABASE_URL" (url-string)})]
      (is (= 0 status) out)
      (is (= "preflight: UpToDate: nothing\ndoctor: 0 error(s), 0 warning(s), 0 note(s); database checked\n" out)))))
