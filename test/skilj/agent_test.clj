(ns skilj.agent-test
  "The agent endpoint end to end, against a real Postgres (see
  skilj.integration-test): who sees and calls which tool, and OAuth
  discovery. Conformance with skilj (Rust), answer by answer, is
  scripts/agent-conformance.sh."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.graphql-test :as gt]
            [skilj.json :as json]))

(use-fixtures :each gt/fresh-database)

;; --- the endpoint --------------------------------------------------------------------

(def ^:private note-schema
  {"type" "object" "properties" {"note" {"type" "string"} "owner" {"type" "string"}} "required" ["note"]})

(defn- noting [name & {:as more}]
  (merge {:name name :schema note-schema :agent-callable true :rest-trigger-allowed true
          :tag-mappings [{:key "note" :field "note"}]
          :decide (fn [p _ _] (if (= "no" (:note p))
                                (skilj/reject "unwanted" "not this note")
                                (skilj/accept (skilj/event "Noted" p))))}
         more))

(def ^:private notes
  {:event-types [{:name "Noted" :schema note-schema :tag-mappings [{:key "note" :field "note"}]}]
   :command-types [(noting "Note" :description "Notes." :rejection-kinds ["unwanted"])
                   (noting "NoRest" :rest-trigger-allowed false)
                   (noting "Unmarked" :agent-callable false)
                   (noting "Treasurer" :required-role "treasurer")
                   (noting "Owned" :tag-mappings [{:key "note" :field "note"} {:key "owner" :field "owner"}]
                           :owner-tag-key "owner")
                   (noting "Broken" :decide (fn [_ _ _] (throw (IllegalStateException. "a secret detail"))))]})

(defn- post [handler authorization message & [headers]]
  (let [r (handler {:method "POST" :path "/v1/mcp"
                    :headers (cond-> (merge {"content-type" "application/json"} headers)
                               authorization (assoc "authorization" authorization))
                    :body (if (string? message) message (json/write-str message))})]
    (assoc r :json (when (seq (:body r)) (json/read-str (:body r))))))

(defn- listed [h credential]
  (mapv #(get % "name") (get-in (post h (str "Bearer " credential) {"jsonrpc" "2.0" "id" 1 "method" "tools/list"})
                                [:json "result" "tools"])))

(defn- call
  "A tool call's structuredContent, or its JSON-RPC error code."
  [h credential tool payload & [key]]
  (let [{answer :json} (post h (str "Bearer " credential)
                             {"jsonrpc" "2.0" "id" 1 "method" "tools/call"
                              "params" {"name" tool "arguments" (cond-> {"payload" payload} key (assoc "idempotency_key" key))}})]
    (or (get-in answer ["error" "code"])
        (get-in answer ["result" "structuredContent"]))))

(defn- role!
  "A Role of `name`, whose subject is its name, granted `level` on `context`."
  [h name context level & [scope]]
  (let [id (get-in (gt/gql h "super" (str "mutation { createRole(name: \"" name "\", superadmin: false, externalSubject: \"" name "\") { id } }"))
                   ["data" "createRole" "id"])
        granted (gt/gql h "super" (str "mutation { grantRoleAccessMapping(roleId: \"" id "\", boundedContext: \"" context
                                          "\", level: " level ", canReadSensitive: false" (when scope (str ", scope: \"" scope "\""))
                                          ") { level } }"))]
    (is (nil? (get granted "errors")) (pr-str granted))
    (gt/jwt name)))

(defn- count-events [app context] (count (skilj/events app context)))

(deftest who-sees-and-calls-what
  (gt/with-app [app h {:contexts {"notes" notes} :agent-endpoint true}]
    (let [writer (role! h "writer" "notes" "WRITE")
          reader (role! h "reader" "notes" "READ")
          treasurer (role! h "treasurer" "notes" "ADMIN")
          scoped (role! h "scoped" "notes" "WRITE" "ann")
          token #(:credential (skilj/create-command-token! app "notes" % {}))]
      (testing "a Role sees the marked commands it may submit, and nothing else exists for it"
        (is (= ["notes-Broken" "notes-NoRest" "notes-Note" "notes-Owned"] (listed h writer)))
        (is (= ["notes-Broken" "notes-NoRest" "notes-Note" "notes-Owned" "notes-Treasurer"] (listed h treasurer)))
        (is (= [] (listed h reader)))
        (doseq [[who tool] [[writer "notes-Unmarked"] [writer "notes-Treasurer"] [writer "notes-Nope"] [writer "other-Note"]
                            [reader "notes-Note"] [writer "nodash"]]]
          (is (= -32602 (call h who tool {"note" "x"})) tool))
        (is (zero? (count-events app "notes")))
        (is (= "accepted" (get (call h treasurer "notes-Treasurer" {"note" "x"}) "outcome"))))
      (testing "outcomes"
        (let [before (count-events app "notes")
              first-call (call h writer "notes-Note" {"note" "a"} "k1")
              again (call h writer "notes-Note" {"note" "a"} "k1")]
          (is (= ["accepted" false] ((juxt #(get % "outcome") #(get % "deduplicated")) first-call)))
          (is (string? (get first-call "correlation_id")))
          (is (= {"outcome" "accepted" "deduplicated" true
                  "triggered_event_sequences" (get first-call "triggered_event_sequences")} again))
          (is (= (inc before) (count-events app "notes"))))
        (is (= {"outcome" "rejected" "kind" "unwanted" "reason" "not this note" "error" "not this note"}
               (call h writer "notes-Note" {"note" "no"})))
        (is (= "payload_does_not_match_schema" (get (call h writer "notes-Note" {"note" 5}) "code")))
        (is (= "reserved_idempotency_key_prefix" (get (call h writer "notes-Note" {"note" "a"} "skilj-deadline:1") "code")))
        (is (= -32602 (call h writer "notes-Note" "{}"))))
      (testing "a decide that throws says nothing about it"
        (is (= {"error" "the tool failed with an internal error"} (call h writer "notes-Broken" {"note" "x"})))
        (is (= {"error" "the tool failed with an internal error"} (call h (token "Broken") "notes-Broken" {"note" "x"}))))
      (testing "owner scopes are checked at the call"
        (is (= "accepted" (get (call h scoped "notes-Owned" {"note" "x" "owner" "ann"}) "outcome")))
        (is (= "grant_scope_mismatch" (get (call h scoped "notes-Owned" {"note" "x" "owner" "bob"}) "code")))
        (let [t (:credential (skilj/create-command-token! app "notes" "Owned" {:scope "ann"}))]
          (is (= "accepted" (get (call h t "notes-Owned" {"note" "y" "owner" "ann"}) "outcome")))
          (is (= "grant_scope_mismatch" (get (call h t "notes-Owned" {"note" "y" "owner" "bob"}) "code")))))
      (testing "a command token sees its own command, when REST may trigger it"
        (let [t (token "Note")]
          (is (= ["notes-Note"] (listed h t)))
          (is (= "accepted" (get (call h t "notes-Note" {"note" "t"} "k1") "outcome")))
          (is (= "reserved_idempotency_key_prefix" (get (call h t "notes-Note" {"note" "a"} "skilj-approval:1") "code")))
          (is (= -32602 (call h t "notes-Owned" {"note" "t"})))
          (is (= 401 (:status (post h (str "Bearer " (first (str/split t #"\.")) ".wrong") "{}"))))
          (skilj/revoke-token! app (first (str/split t #"\.")))
          (is (= 401 (:status (post h (str "Bearer " t) "{}")))))
        (is (= [] (listed h (token "NoRest"))))
        (is (= -32602 (call h (token "NoRest") "notes-NoRest" {"note" "t"})))
        (is (= [] (listed h (token "Unmarked")))))
      (testing "a command that needs approval is proposed"
        (db/execute! (:ds app) ["INSERT INTO bc_notes.command_approval_policies (command_type_name, deadline_seconds, allow_self_approval)
                                 VALUES ('Note', 3600, false)"])
        (let [before (count-events app "notes")
              {:strs [outcome proposal_id]} (call h writer "notes-Note" {"note" "p"})]
          (is (= "pending_approval" outcome))
          (is (= [{:payload "{\"note\":\"p\"}"}]
                 (db/query (:ds app) ["SELECT payload FROM bc_notes.command_proposals WHERE id = ?" proposal_id])))
          (is (= before (count-events app "notes")))))
      (testing "an archived bounded context is refused at the call"
        (db/execute! (:ds app) ["UPDATE bounded_contexts SET status = 'archived' WHERE name = 'notes'"])
        (is (= "bounded_context_archived" (get (call h writer "notes-NoRest" {"note" "x"}) "code")))))))

(deftest tenants-get-tools-of-their-own-name
  (gt/with-app [app h {:contexts {"notes" notes} :agent-endpoint true}]
    (let [id (get-in (gt/gql h "super" "mutation { createRole(name: \"writer\", superadmin: false, externalSubject: \"writer\") { id } }")
                     ["data" "createRole" "id"])
          created (gt/gql h "super" (str "mutation { createBoundedContextFromTemplate(template: \"notes\", name: \"tenant_a\","
                                         " roleId: \"" id "\", level: WRITE, canReadSensitive: false) { __typename } }"))
          writer (gt/jwt "writer")]
      (is (nil? (get created "errors")) (pr-str created))
      (is (= ["tenant_a-Broken" "tenant_a-NoRest" "tenant_a-Note" "tenant_a-Owned"] (listed h writer)))
      (is (= "accepted" (get (call h writer "tenant_a-Note" {"note" "x"}) "outcome")))
      (is (= -32602 (call h writer "notes-Note" {"note" "x"})))
      (is (= [1 0] [(count-events app "tenant_a") (count-events app "notes")])))))

(def ^:private metadata-request
  {:method "GET" :path "/.well-known/oauth-protected-resource/v1/mcp" :headers {"origin" "https://a.example"}})

(defn- challenge [response] (get-in response [:headers "www-authenticate"]))

(deftest oauth-discovery
  (let [url "https://x.example/api/v1/mcp"
        metadata-url "https://x.example/.well-known/oauth-protected-resource/api/v1/mcp"]
    (gt/with-app [app h {:contexts {"notes" notes} :agent-endpoint {:url url}}]
      (let [graphql-jwt (role! h "writer" "notes" "WRITE")
            endpoint-jwt (gt/jwt "writer" url)
            {:keys [status headers body]} (h metadata-request)]
        (is (= 200 status))
        (is (= "max-age=3600" (get headers "cache-control")))
        (is (= {"resource" url "authorization_servers" ["test-issuer"] "bearer_methods_supported" ["header"]}
               (json/read-str body)))
        (is (= 404 (:status (h {:method "GET" :path "/.well-known/oauth-protected-resource"}))))
        (testing "a challenge says whether a credential was presented"
          (doseq [authorization [nil "Basic dTpw" "Bearer one" "Bearer a.b.c.d" "Bearer .b"]]
            (is (= (str "Bearer resource_metadata=\"" metadata-url "\"") (challenge (post h authorization "{}")))
                authorization))
          (is (= (str "Bearer resource_metadata=\"" metadata-url "\", error=\"invalid_token\"")
                 (challenge (post h (str "Bearer " graphql-jwt) "{}")))))
        (testing "tokens are for the endpoint or for GraphQL, not both"
          (is (seq (listed h endpoint-jwt)))
          (is (get (gt/gql #(h (assoc-in % [:headers "authorization"] (str "Bearer " endpoint-jwt))) nil "{ epoch }")
                   "errors")))))))

(deftest without-a-url-nothing-is-discovered
  (gt/with-app [app h {:agent-endpoint true}]
    (is (= 404 (:status (h metadata-request))))
    (is (= "Bearer" (challenge (post h nil "{}"))))))

(deftest off-unless-asked-for
  (gt/with-app [app h]
    (is (= 404 (:status (post h nil "{}"))))))
