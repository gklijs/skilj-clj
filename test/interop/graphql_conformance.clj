(ns interop.graphql-conformance
  "Sends the same GraphQL requests, as the same callers, to a skilj (Rust)
  server and to skilj-clj on the same database, and compares the schema each
  caller sees and the answers. Run by scripts/graphql-conformance.sh.

    clojure -M:test -m interop.graphql-conformance <database url> <rust graphql url> <skilj checkout> <bootstrap secret>

  The callers' JWTs are signed with the skilj demo's fixed, public test key
  (read from skilj-demo/src/bin/server.rs), which skilj-clj's identity
  provider trusts through a JWKS this namespace serves."
  (:require [clojure.string :as str]
            [interop.banking :as banking]
            [interop.graphql-schema :as gs]
            [interop.graphql-ws :as ws]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.json :as json])
  (:import (com.sun.net.httpserver HttpHandler HttpServer)
           (java.net InetSocketAddress)
           (java.security KeyFactory Signature)
           (java.security.spec PKCS8EncodedKeySpec)
           (java.util Base64)))

(defn- demo-constant [source name]
  (second (re-find (re-pattern (str "(?s)const " name ": &str = \"(.*?)\";")) source)))

(defn- serve-jwks [n e kid]
  (let [server (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
        body (json/write-str {"keys" [{"kty" "RSA" "alg" "RS256" "use" "sig" "kid" kid "n" n "e" e}]})]
    (.createContext server "/jwks.json"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [b (.getBytes body "UTF-8")]
                          (.set (.getResponseHeaders ex) "content-type" "application/json")
                          (.sendResponseHeaders ex 200 (alength b))
                          (with-open [o (.getResponseBody ex)] (.write o b))))))
    (.start server)
    {:url (str "http://127.0.0.1:" (.getPort (.getAddress server)) "/jwks.json") :stop #(.stop server 0)}))

(defn- signer [pem kid issuer audience]
  (let [der (.decode (Base64/getMimeDecoder) (-> pem (str/replace "-----BEGIN PRIVATE KEY-----" "")
                                                 (str/replace "-----END PRIVATE KEY-----" "")))
        key (.generatePrivate (KeyFactory/getInstance "RSA") (PKCS8EncodedKeySpec. der))
        b64 #(.encodeToString (.withoutPadding (Base64/getUrlEncoder)) %)]
    (fn [sub]
      (let [input (str (b64 (.getBytes (json/write-ordered (array-map "typ" "JWT" "alg" "RS256" "kid" kid)) "UTF-8")) "."
                       (b64 (.getBytes (json/write-ordered (array-map "aud" audience
                                                                      "exp" (+ 3600 (quot (System/currentTimeMillis) 1000))
                                                                      "iss" issuer "sub" sub)) "UTF-8")))
            sig (doto (Signature/getInstance "SHA256withRSA") (.initSign key) (.update (.getBytes input "UTF-8")))]
        (str input "." (b64 (.sign sig)))))))

(defn- normalise-sdl
  "SDL as a sorted set of definitions, so order doesn't count."
  [sdl]
  (when sdl (vec (sort (map str/trim (str/split sdl #"\n\n+"))))))

(defn- first-difference [a b path]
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

(def ^:private masked #{"id" "createdAt" "revokedAt" "secret" "epoch" "correlationId" "triggeredEventSequences"
                         "proposalId" "cursor" "decidedAt" "commandId"})

(declare mask)

(defn- ws-mask
  "`mask`, with the sequences of live events too: each server writes its own."
  [x]
  (cond
    (map? x) (into (sorted-map) (map (fn [[k v]] [k (if (and (#{"sequence" "asOfSequence"} k) (some? v)) "<masked>" (ws-mask v))])) x)
    (sequential? x) (mapv ws-mask x)
    :else (mask x)))

(defn- mask [x]
  (cond
    (map? x) (into (sorted-map) (map (fn [[k v]] [k (if (and (masked k) (some? v)) "<masked>" (mask v))])) x)
    (sequential? x) (mapv mask x)
    :else x))

(defn- errors-in-path-order
  "A query's answer with its errors sorted by path. async-graphql resolves a
  query's fields together (`FuturesUnordered`) and adds each field's error
  as its future finishes, so skilj lists them in whatever order they finished:
  two refused fields that each wait on the database come back either way
  round. A mutation's root fields run one after the other, so its errors are
  compared as they come. Errors without a path are ordered by the rest,
  their locations among it."
  [query operation-name answer]
  (let [mutation? (re-find (if operation-name
                             (re-pattern (str "\\bmutation\\s+" operation-name "\\b"))
                             #"^\s*mutation\b")
                           query)]
    (cond-> answer
      (and (not mutation?) (map? answer) (sequential? (get answer "errors")))
      (update "errors" #(vec (sort-by (fn [e] [(pr-str (get e "path")) (pr-str e)]) %))))))

(def ^:private document-filed
  (let [ref-schema {"type" "object" "properties" {"$blob" {"type" "string"} "sha256" {"type" "string"}
                                                  "size" {"type" "integer"} "media_type" {"type" "string"}}}]
    {:name "DocumentFiled"
     :schema {"type" "object" "properties" {"id" {"type" "string"} "doc" ref-schema "hidden" ref-schema}}
     :tag-mappings [{:key "document" :field "id"}]
     :blob-fields [{:field "doc"} {:field "hidden"}]
     :private-fields [{:field "hidden" :kind :own}]
     :direct-creation-allowed true}))

(defn- cases
  "[name caller query]: `%u` in a query is replaced by a value unique to each
  server (ZR, ZC), and either is replaced back in the answer; `ctx_%l` is
  the bounded context name made of it."
  [reader-id superadmin-id]
  (let [role "{ id externalSubject name superadmin status createdAt revokedAt identitySubjectKey }"
        mapping (str "{ role " role " level canReadSensitive scope capabilities delegable status }")
        context (str "{ name status createdAt createdBy { kind role " role " } accessMappings " mapping " }")
        event-type "{ name schema schemaVersion tagMappings { key field blind } ownerTagKey sensitiveFields { field subjectKey subjectField } blobFields { field subjectKey subjectField } externalCreationAllowed directCreationAllowed systemTriggeredAllowed systemTriggeredSchedule schedulePosition lastFiredAt eventReadAllowed privateFields { field kind capability addresseeField } }"
        command-type "{ name schema schemaVersion tagMappings { key field blind } ownerTagKey sensitiveFields { field } restTriggerAllowed privateFields { field } consistencyQuery { eventTypes tagMappings { key field blind } latest snapshot } requiresApproval approvalPolicy { approverRole } }"
        err "{ __typename }"
        register-event (fn [name mappings sensitive private extra]
                         (str "mutation($s: String!) { registerEventType(boundedContext: \"banking\", name: \"" name "\", schema: $s, "
                              "tagMappings: " mappings ", sensitiveFields: " sensitive ", privateFields: " private ", " extra
                              " externalCreationAllowed: true, directCreationAllowed: false, systemTriggeredAllowed: false,"
                              " eventReadAllowed: true) " event-type " }"))
        register-command (fn [name extra]
                           (str "mutation($s: String!) { registerCommandType(boundedContext: \"banking\", name: \"" name "\", schema: $s, "
                                "tagMappings: [{key: \"account\", field: \"account\"}], sensitiveFields: [], privateFields: [], " extra
                                " restTriggerAllowed: true) " (str/replace command-type "consistencyQuery { eventTypes tagMappings { key field blind } latest snapshot } " "")
                                " }"))
        proj-schema (json/write-str {"type" "object" "properties" {"total" {"type" "integer"}}})
        proj-schema-2 (json/write-str {"type" "object" "properties" {"total" {"type" "integer"} "count" {"type" "integer"}}})
        proj-schema-broken (json/write-str {"type" "object" "properties" {"total" {"type" "string"}}})
        reg-schema (json/write-str {"type" "object" "properties" {"amount" {"type" "integer"} "account" {"type" "string"}
                                                                   "note" {"type" "string"}}
                                    "required" ["amount" "account"]})
        reg-schema-2 (json/write-str {"type" "object" "properties" {"amount" {"type" "integer"} "account" {"type" "string"}
                                                                     "note" {"type" "string"} "extra" {"type" "string"}}
                                      "required" ["amount" "account"]})
        blob-ref {"type" "object" "properties" {"$blob" {"type" "string"} "sha256" {"type" "string"}
                                                 "size" {"type" "integer"} "media_type" {"type" "string"}}}
        blob-schema (json/write-str {"type" "object" "properties" {"amount" {"type" "integer"} "account" {"type" "string"}
                                                                    "note" {"type" "string"} "doc" blob-ref
                                                                    "docs" {"type" "array" "items" blob-ref}}
                                     "required" ["amount" "account"]})
        register-blobs (fn [name blobs & [sensitive private]]
                         (register-event name "[{key: \"account\", field: \"account\"}]" (or sensitive "[]") (or private "[]")
                                         (str "blobFields: " blobs ",")))
        reg-schema-broken (json/write-str {"type" "object" "properties" {"amount" {"type" "string"} "account" {"type" "string"}
                                                                          "note" {"type" "string"} "extra" {"type" "string"}}
                                           "required" ["amount" "account"]})]
    [["epoch" :reader "{ epoch }"]
     ["epoch" :anonymous "{ epoch }"]
     ["a refused mutation between two accepted ones" :admin
      "mutation($p: String!) { a: submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p) { accepted } b: revokeToken(tokenId: \"nope\") { __typename } c: submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p) { accepted } }"
      {"p" "{\"account_id\":\"mix-%u\",\"amount\":5}"}]
     ["a refused field next to another" :reader "{ a: __typename listPrivateFieldGrants(boundedContext: \"courses\") { id } }"]
     ["refused fields only" :reader "{ a: listPrivateFieldGrants(boundedContext: \"courses\") { id } b: listPrivateFieldGrants(boundedContext: \"nowhere\") { id } }"]
     ["create a superadmin again" :anonymous "mutation { createSuperadmin(bootstrapSecret: \"x\", name: \"x\", externalSubject: \"x\") { id } }"]
     ["create a role" :superadmin (str "mutation { createRole(name: \"R %u\", superadmin: false, externalSubject: \"subject-%u\") " role " }")]
     ["create a role for a claimed subject" :superadmin (str "mutation { createRole(name: \"R\", superadmin: false, externalSubject: \"conformance-reader\") " role " }")]
     ["create a role, not a superadmin" :admin (str "mutation { createRole(name: \"R\", superadmin: false, externalSubject: \"s-%u\") " role " }")]
     ["create a role, anonymous" :anonymous (str "mutation { createRole(name: \"R\", superadmin: false, externalSubject: \"s-%u\") " role " }")]
     ["grant to an unknown role" :superadmin (str "mutation { grantRoleAccessMapping(roleId: \"nope\", boundedContext: \"banking\", level: READ, canReadSensitive: false) " mapping " }")]
     ["grant in an unknown context" :superadmin (str "mutation { grantRoleAccessMapping(roleId: \"" reader-id "\", boundedContext: \"nowhere\", level: READ, canReadSensitive: false) " mapping " }")]
     ["grant twice" :superadmin (str "mutation { grantRoleAccessMapping(roleId: \"" reader-id "\", boundedContext: \"banking\", level: READ, canReadSensitive: false) " mapping " }")]
     ["bounded context names" :superadmin "{ boundedContexts { name } }"]
     ["bounded contexts" :superadmin (str "{ boundedContexts " context " }")]
     ["bounded contexts, not a superadmin" :admin "{ boundedContexts { name } }"]
     ["add a bounded context" :superadmin (str "mutation { addBoundedContext(name: \"ctx_%l\") " context " }")]
     ["add a taken bounded context" :superadmin "mutation { addBoundedContext(name: \"banking\") { name } }"]
     ["add an invalid bounded context" :superadmin "mutation { addBoundedContext(name: \"Not-Valid\") { name } }"]
     ["archive the admin context" :superadmin "mutation { archiveBoundedContext(name: \"admin\") { name } }"]
     ["archive without a grant" :reader "mutation { archiveBoundedContext(name: \"courses\") { name } }"]
     ["archive as a reader" :reader "mutation { archiveBoundedContext(name: \"banking\") { name } }"]
     ["grant a capability" :superadmin (str "mutation { grantCapability(roleId: \"" reader-id "\", boundedContext: \"banking\", capability: \"cap-%u\") { level status role { name } } }")]
     ["grant an invalid capability" :superadmin (str "mutation { grantCapability(roleId: \"" reader-id "\", boundedContext: \"banking\", capability: \"Not Valid\") " mapping " }")]
     ["grant a capability as an admin without delegation" :admin (str "mutation { grantCapability(roleId: \"" reader-id "\", boundedContext: \"banking\", capability: \"x\") " mapping " }")]
     ["revoke a capability not held" :superadmin (str "mutation { revokeCapability(roleId: \"" reader-id "\", boundedContext: \"banking\", capability: \"never\") " mapping " }")]
     ["delegable on a read grant" :superadmin (str "mutation { setDelegableCapabilities(roleId: \"" reader-id "\", boundedContext: \"banking\", delegable: [\"a\"]) " mapping " }")]
     ["capability delegation" :admin "{ capabilityDelegation(boundedContext: \"banking\") { delegable grants { roleName } } }"]
     ["capability delegation as a reader" :reader "{ capabilityDelegation(boundedContext: \"banking\") { delegable } }"]
     ["capability history" :superadmin (str "{ capabilityHistory(roleId: \"" reader-id "\", boundedContext: \"banking\") { known held level canReadSensitive scope delegable } }")]
     ["event types" :admin (str "{ eventTypes(boundedContext: \"banking\") " event-type " }")]
     ;; Not asked of unscheduled types: skilj answers their null policy with an
     ;; "invalid item for enum" error (a bug in skilj), skilj-clj with null.
     ["scheduled event types" :admin (str "{ scheduledEventTypes(boundedContext: \"courses\") { name missedOccurrencePolicy systemTriggeredSchedule } }")]
     ["command types" :admin (str "{ commandTypes(boundedContext: \"banking\") " command-type " }")]
     ["event types as a reader" :reader (str "{ eventTypes(boundedContext: \"banking\") { name } }")]
     ["create an event read token" :admin (str "mutation { createEventReadToken(boundedContext: \"banking\", eventTypeName: \"MoneyDeposited\", scope: \"s\", startFrom: AT_SEQUENCE, startAtSequence: 3) { id secret status createdAt revokedAt scope startFrom startAtSequence startAtTime eventType " event-type " } }")]
     ["create a command token" :admin (str "mutation { createCommandToken(boundedContext: \"banking\", commandTypeName: \"DepositMoney\") { id status scope commandType " command-type " } }")]
     ["create a token for an unknown type" :admin "mutation { createExternalEventToken(boundedContext: \"banking\", eventTypeName: \"Nope\") { id } }"]
     ["create a token with a bad start" :admin "mutation { createEventReadToken(boundedContext: \"banking\", eventTypeName: \"MoneyDeposited\", startFrom: AT_TIME) { id } }"]
     ["query events" :admin "{ queryEvents(boundedContext: \"banking\", eventTypes: []) { sequence payload blobs { id } } }"]
     ["query events of a type, after a sequence" :admin "{ queryEvents(boundedContext: \"banking\", eventTypes: [\"MoneyDeposited\"], afterSequence: 0) { sequence payload } }"]
     ["query events by tag" :admin "{ queryEvents(boundedContext: \"banking\", eventTypes: [], tags: [{key: \"account\", value: \"acc-2\"}, {key: \"account\", value: \"nope\"}]) { sequence payload } }"]
     ["query events with no tags" :admin "{ queryEvents(boundedContext: \"banking\", eventTypes: [], tags: []) { sequence } }"]
     ["query events up to" :admin "{ queryEvents(boundedContext: \"banking\", eventTypes: [], upToSequence: 1) { sequence } }"]
     ["query events of an unknown type" :admin "{ queryEvents(boundedContext: \"banking\", eventTypes: [\"Nope\"]) { sequence } }"]
     ["count events" :admin "{ countEvents(boundedContext: \"banking\", eventTypes: [\"MoneyDeposited\", \"MoneyWithdrawn\"]) }"]
     ["count events by tag" :admin "{ countEvents(boundedContext: \"banking\", eventTypes: [], tags: [{key: \"account\", value: \"acc-1\"}]) }"]
     ["inspect an event" :admin "{ inspectEvent(boundedContext: \"banking\", sequence: 2) { event { createdAt correlationId causationId origin { kind sourceContent sourceContext triggeringCommandType { name } triggeringCommandPayload } } renderedPayload retractedBy doubtedBy } }"]
     ["inspect a missing event" :admin "{ inspectEvent(boundedContext: \"banking\", sequence: 999) { renderedPayload } }"]
     ;; The row the Rust demo's catch-up folded, read by both.
     ["inspect a snapshot" :admin "{ inspectSnapshot(boundedContext: \"banking\", snapshotName: \"AccountBalanceSnapshot\", tagValue: \"acc-2\") { tagKey tagValue version asOfSequence state updatedAt } }"]
     ["inspect a snapshot of an untouched value" :admin "{ inspectSnapshot(boundedContext: \"banking\", snapshotName: \"AccountBalanceSnapshot\", tagValue: \"nobody\") { state } }"]
     ["inspect an unknown snapshot" :admin "{ inspectSnapshot(boundedContext: \"banking\", snapshotName: \"Nope\", tagValue: \"acc-2\") { state } }"]
     ["inspect a snapshot as a reader" :reader "{ inspectSnapshot(boundedContext: \"banking\", snapshotName: \"AccountBalanceSnapshot\", tagValue: \"acc-2\") { state } }"]
     ["search used tags" :admin "{ searchUsedTags(boundedContext: \"banking\", key: \"account\") { key value } }"]
     ["search used tags of a type, with a prefix" :admin "{ searchUsedTags(boundedContext: \"banking\", key: \"account\", prefix: \"acc-1\", eventTypeName: \"MoneyWithdrawn\", limit: 5) { key value } }"]
     ["search used tags of an unknown type" :admin "{ searchUsedTags(boundedContext: \"banking\", key: \"account\", eventTypeName: \"Nope\") { key } }"]
     ["submit a command" :admin "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p) { accepted rejectionReason rejectionKind deduplicated correlationId pendingApproval proposalId matchingEventsTruncated triggeredEventSequences matchingEvents { sequence } } }" {"p" "{ \"amount\": 3, \"account_id\": \"g-%u\" }"}]
     ["submit a command that's rejected" :admin "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"WithdrawMoney\", payload: $p) { accepted rejectionReason rejectionKind deduplicated correlationId matchingEventsTruncated triggeredEventSequences matchingEvents { sequence eventTypeName payload } } }" {"p" "{\"amount\":1000,\"account_id\":\"acc-1\"}"}]
     ["submit with a key" :admin "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p, idempotencyKey: \"k-%u\") { accepted deduplicated } }" {"p" "{\"amount\":1,\"account_id\":\"g-%u\"}"}]
     ["submit repeating the key" :admin "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p, idempotencyKey: \"k-%u\") { accepted deduplicated correlationId } }" {"p" "{\"amount\":1,\"account_id\":\"g-%u\"}"}]
     ["submit as a reader" :reader "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p) { accepted } }" {"p" "{\"amount\":1,\"account_id\":\"g\"}"}]
     ["submit without a grant" :nobody "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p) { accepted } }" {"p" "{\"amount\":1,\"account_id\":\"g\"}"}]
     ["submit an unknown command type" :admin "mutation { submitCommand(boundedContext: \"banking\", commandTypeName: \"Nope\", payload: \"{}\") { accepted } }"]
     ["submit a payload off the schema" :admin "mutation { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: \"{}\") { accepted } }"]
     ["submit with a reserved key" :admin "mutation { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: \"{}\", idempotencyKey: \"skilj-approval:x\") { accepted } }"]
     ["submit commands" :admin "mutation($a: String!, $b: String!) { submitCommands(boundedContext: \"banking\", commands: [{commandTypeName: \"DepositMoney\", payload: $a}, {commandTypeName: \"Nope\", payload: \"{}\"}, {commandTypeName: \"WithdrawMoney\", payload: $b}]) { result { accepted rejectionKind triggeredEventSequences matchingEventsTruncated matchingEvents { eventTypeName payload } } error { code message hint guide } } }" {"a" "{\"amount\":2,\"account_id\":\"b-%u\"}" "b" "{\"amount\":5,\"account_id\":\"b-%u\"}"}]
     ["submit commands without a grant" :nobody "mutation { submitCommands(boundedContext: \"banking\", commands: []) { error { code } } }"]
     ["dry run a command" :admin "query($p: String!) { dryRunCommand(boundedContext: \"banking\", commandTypeName: \"WithdrawMoney\", payload: $p) { accepted rejectionReason rejectionKind events { eventTypeName payload } matchingEvents { sequence eventTypeName payload } matchingEventsTruncated } }" {"p" "{\"amount\":10,\"account_id\":\"acc-1\"}"}]
     ["dry run a rejected command" :admin "query($p: String!) { dryRunCommand(boundedContext: \"banking\", commandTypeName: \"WithdrawMoney\", payload: $p) { accepted rejectionReason rejectionKind events { eventTypeName } matchingEvents { sequence } } }" {"p" "{\"amount\":10000,\"account_id\":\"acc-1\"}"}]
     ["fetch commands" :admin "{ fetchCommands(boundedContext: \"banking\", commandTypes: []) { id createdAt payload blobs { id } } }"]
     ["fetch commands of a type, in a window" :admin "{ fetchCommands(boundedContext: \"banking\", commandTypes: [\"WithdrawMoney\", \"WithdrawMoney\"], after: \"2020-01-01T00:00:00Z\", before: \"2999-01-01T00:00:00+02:00\") { payload } }"]
     ["fetch commands before 2020" :admin "{ fetchCommands(boundedContext: \"banking\", commandTypes: [], before: \"2020-01-01T00:00:00Z\") { payload } }"]
     ["fetch the command behind an event" :admin "{ fetchCommands(boundedContext: \"banking\", commandTypes: [], triggeredEvent: 2) { payload } }"]
     ["fetch commands of an unknown type" :admin "{ fetchCommands(boundedContext: \"banking\", commandTypes: [\"Nope\"]) { id } }"]
     ["fetch commands with a bad timestamp" :admin "{ fetchCommands(boundedContext: \"banking\", commandTypes: [], after: \"yesterday\") { id } }"]
     ["fetch commands with a short timestamp" :admin "{ fetchCommands(boundedContext: \"banking\", commandTypes: [], before: \"20\") { id } }"]
     ["fetch commands with a bad date" :admin "{ fetchCommands(boundedContext: \"banking\", commandTypes: [], before: \"2020-13-01T00:00:00Z\") { id } }"]
     ["fetch commands for a missing event" :admin "{ fetchCommands(boundedContext: \"banking\", commandTypes: [], triggeredEvent: 99999) { id } }"]
     ["fetch commands after an unknown command" :admin "{ fetchCommands(boundedContext: \"banking\", commandTypes: [], afterCommandId: \"nope\") { id } }"]
     ["fetch commands by an unknown correlation" :admin "{ fetchCommands(boundedContext: \"banking\", commandTypes: [], correlationId: \"nope\") { id } }"]
     ["fetch commands as a reader" :reader "{ fetchCommands(boundedContext: \"banking\", commandTypes: []) { id } }"]
     ["a projection" :reader "{ projection(boundedContext: \"banking\", name: \"AccountBalance\", key: \"acc-1\") { __typename ... on banking_AccountBalance { balance asOfSequence } } }"]
     ["a projection, waiting" :admin "{ projection(boundedContext: \"banking\", name: \"AccountBalance\", key: \"acc-2\", waitForSequence: 1) { ... on banking_AccountBalance { balance asOfSequence } } }"]
     ["a projection, waiting past the latest" :admin "{ projection(boundedContext: \"banking\", name: \"AccountBalance\", key: \"acc-2\", waitForSequence: 100000) { __typename } }"]
     ["a projection instance never written" :reader "{ projection(boundedContext: \"banking\", name: \"AccountBalance\", key: \"never\") { ... on banking_AccountBalance { balance asOfSequence } } }"]
     ["an unknown projection" :reader "{ projection(boundedContext: \"banking\", name: \"Nope\") { __typename } }"]
     ["a projection without a grant" :nobody "{ projection(boundedContext: \"banking\", name: \"AccountBalance\") { __typename } }"]
     ["a projection's schema" :reader "{ projectionSchema(boundedContext: \"banking\", name: \"AccountBalance\") { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } }"]
     ["an unknown projection's schema" :reader "{ projectionSchema(boundedContext: \"banking\", name: \"Nope\") { name } }"]
     ["projections" :admin "{ projections(boundedContext: \"banking\") { name schemaVersion consumedEventTypes { name schemaVersion } sync caughtUpTo pendingRebuild { status } } }"]
     ["capability overview" :superadmin "{ capabilityOverview { boundedContext required held requiredButNotHeld heldButNotRequired projections { name requiresCapability } } }"]
     ["set payload limits" :superadmin "mutation { setPayloadLimits(boundedContext: \"banking\", maxPayloadBytes: 30) { boundedContext maxPayloadBytes warnPayloadBytes maxPayloadBytesOverride warnPayloadBytesOverride } }"]
     ["submit over the payload limit" :admin "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p) { accepted } }" {"p" "{\"amount\":1,\"account_id\":\"a-very-long-account-identifier\"}"}]
     ["submit an event over the payload limit" :admin "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p) { accepted } }" {"p" "{\"amount\":1,\"account_id\":\"a-12345\"}"}]
     ["reset payload limits" :superadmin "mutation { setPayloadLimits(boundedContext: \"banking\", warnPayloadBytes: 10) { maxPayloadBytes warnPayloadBytes maxPayloadBytesOverride warnPayloadBytesOverride } }"]
     ["set a negative payload limit" :superadmin "mutation { setPayloadLimits(boundedContext: \"banking\", maxPayloadBytes: -1) { maxPayloadBytes } }"]
     ["set payload limits of an unknown context" :superadmin "mutation { setPayloadLimits(boundedContext: \"nope\") { maxPayloadBytes } }"]
     ["set payload limits as an admin" :admin "mutation { setPayloadLimits(boundedContext: \"banking\") { maxPayloadBytes } }"]
     ["delete an active context" :superadmin "mutation { deleteBoundedContext(name: \"banking\") { name } }"]
     ["delete an unknown context" :superadmin "mutation { deleteBoundedContext(name: \"nope\") { name } }"]
     ["delete a context as an admin" :admin "mutation { deleteBoundedContext(name: \"banking\") { name } }"]
     ["grant oneself the new context" :superadmin (str "mutation { grantRoleAccessMapping(roleId: \"" superadmin-id "\", boundedContext: \"ctx_%l\", level: ADMIN, canReadSensitive: false) { level } }")]
     ["archive a new context" :superadmin "mutation { archiveBoundedContext(name: \"ctx_%l\") { name status } }"]
     ["delete it" :superadmin (str "mutation { deleteBoundedContext(name: \"ctx_%l\") " context " }")]
     ["delete it again" :superadmin "mutation { deleteBoundedContext(name: \"ctx_%l\") { name } }"]
     ["list private field grants, none" :admin "{ listPrivateFieldGrants(boundedContext: \"banking\") { id grantor { name } grantee { externalSubject } eventSequence commandId field status createdAt revokedAt } }"]
     ["grant private field access to every record" :admin (str "mutation { grantPrivateFieldAccessForEvent(boundedContext: \"banking\", granteeRoleId: \"" reader-id "\") { id grantor { name } grantee { externalSubject } eventSequence commandId field status createdAt revokedAt } }")]
     ["grant private field access to a command" :admin (str "mutation { grantPrivateFieldAccessForCommand(boundedContext: \"banking\", granteeRoleId: \"" reader-id "\", field: \"f\") { id grantor { name } grantee { externalSubject } eventSequence commandId field status createdAt revokedAt } }")]
     ["grant private field access to an event without private fields" :admin (str "mutation { grantPrivateFieldAccessForEvent(boundedContext: \"banking\", granteeRoleId: \"" reader-id "\", eventSequence: 2) { id } }")]
     ["grant private field access to an undeclared field" :admin (str "mutation { grantPrivateFieldAccessForEvent(boundedContext: \"banking\", granteeRoleId: \"" reader-id "\", eventSequence: 2, field: \"amount\") { id } }")]
     ["grant private field access to an empty field" :reader (str "mutation { grantPrivateFieldAccessForEvent(boundedContext: \"banking\", granteeRoleId: \"" reader-id "\", field: \"\") { id } }")]
     ["grant private field access to a missing event" :admin (str "mutation { grantPrivateFieldAccessForEvent(boundedContext: \"banking\", granteeRoleId: \"" reader-id "\", eventSequence: 99999) { id } }")]
     ["grant private field access to a missing command" :admin (str "mutation { grantPrivateFieldAccessForCommand(boundedContext: \"banking\", granteeRoleId: \"" reader-id "\", commandId: \"nope\") { id } }")]
     ["grant private field access to an unknown role" :admin "mutation { grantPrivateFieldAccessForEvent(boundedContext: \"banking\", granteeRoleId: \"nope\", eventSequence: 99999) { id } }"]
     ["grant private field access without a grant" :nobody (str "mutation { grantPrivateFieldAccessForEvent(boundedContext: \"banking\", granteeRoleId: \"" reader-id "\") { id } }")]
     ["list private field grants" :admin "{ listPrivateFieldGrants(boundedContext: \"banking\") { id grantor { name } grantee { externalSubject } eventSequence commandId field status createdAt revokedAt } }"]
     ["list another's private field grants as a reader" :reader (str "{ listPrivateFieldGrants(boundedContext: \"banking\", grantorRoleId: \"" superadmin-id "\") { id } }")]
     ["list one's own private field grants as a reader" :reader (str "{ listPrivateFieldGrants(boundedContext: \"banking\", grantorRoleId: \"" reader-id "\") { id } }")]
     ["list an unknown role's private field grants" :admin "{ listPrivateFieldGrants(boundedContext: \"banking\", grantorRoleId: \"nope\") { id } }"]
     ["revoke an unknown private field grant" :admin "mutation { revokePrivateFieldAccess(boundedContext: \"banking\", grantId: \"nope\") { id } }"]
     ["rebuild a projection with nothing staged" :admin "mutation { rebuildProjection(boundedContext: \"banking\", name: \"AccountBalance\") { status } }"]
     ["discard a rebuild with nothing staged" :admin "mutation { discardProjectionRebuild(boundedContext: \"banking\", name: \"AccountBalance\") { status } }"]
     ["rebuild an unknown projection" :admin "mutation { rebuildProjection(boundedContext: \"banking\", name: \"Nope\") { status } }"]
     ["rebuild a projection as a reader" :reader "mutation { rebuildProjection(boundedContext: \"banking\", name: \"AccountBalance\") { status } }"]
     ["register an event type" :admin (register-event "Reg%u" "[{key: \"account\", field: \"account\"}]" "[]" "[{field: \"note\", kind: OWN}]" "") {"s" reg-schema}]
     ["register it again" :admin (register-event "Reg%u" "[{key: \"account\", field: \"account\"}]" "[]" "[{field: \"note\", kind: OWN}]" "") {"s" reg-schema}]
     ["evolve its schema" :admin (register-event "Reg%u" "[{key: \"account\", field: \"account\"}, {key: \"n\", field: \"note\"}]" "[]" "[]" "") {"s" reg-schema-2}]
     ["break its schema" :admin (register-event "Reg%u" "[{key: \"account\", field: \"account\"}, {key: \"n\", field: \"note\"}]" "[]" "[]" "") {"s" reg-schema-broken}]
     ["drop a tag mapping key" :admin (register-event "Reg%u" "[{key: \"account\", field: \"account\"}]" "[]" "[]" "") {"s" reg-schema-2}]
     ["register an invalid schema" :admin (register-event "Bad%u" "[]" "[]" "[]" "") {"s" "nope"}]
     ["register a schema that isn't one" :admin (register-event "Bad%u" "[]" "[]" "[]" "") {"s" "{\"type\": 5}"}]
     ["register a mapping of an unknown field" :admin (register-event "Bad%u" "[{key: \"k\", field: \"nope\"}]" "[]" "[]" "") {"s" reg-schema}]
     ["register an unmapped owner key" :admin (register-event "Bad%u" "[]" "[]" "[]" "ownerTagKey: \"k\",") {"s" reg-schema}]
     ["register a sensitive integer" :admin (register-event "Bad%u" "[]" "[{field: \"amount\", subjectKey: \"customer\", subjectField: \"account\"}]" "[]" "") {"s" reg-schema}]
     ["register a reserved subject key" :admin (register-event "Bad%u" "[]" "[{field: \"note\", subjectKey: \"secret\", subjectField: \"account\"}]" "[]" "") {"s" reg-schema}]
     ["register a bad capability" :admin (register-event "Bad%u" "[]" "[]" "[{field: \"note\", kind: CAPABILITY, capability: \"Not Valid\"}]" "") {"s" reg-schema}]
     ["register an addressed field without addressee" :admin (register-event "Bad%u" "[]" "[]" "[{field: \"note\", kind: ADDRESSED}]" "") {"s" reg-schema}]
     ["register a sensitive tag" :admin (register-event "Bad%u" "[{key: \"n\", field: \"note\"}]" "[{field: \"note\", subjectKey: \"customer\", subjectField: \"account\"}]" "[]" "") {"s" reg-schema}]
     ["register a private tag" :admin (register-event "Bad%u" "[{key: \"n\", field: \"note\"}]" "[]" "[{field: \"note\", kind: OWN}]" "") {"s" reg-schema}]
     ["register a private sensitive field" :admin (register-event "Bad%u" "[]" "[{field: \"note\", subjectKey: \"customer\", subjectField: \"account\"}]" "[{field: \"note\", kind: OWN}]" "") {"s" reg-schema}]
     ["register a schedule-less system type" :admin (str/replace (register-event "Bad%u" "[]" "[]" "[]" "") "systemTriggeredAllowed: false" "systemTriggeredAllowed: true") {"s" reg-schema}]
     ["register a reserved name" :admin (register-event "EventRetracted" "[]" "[]" "[]" "") {"s" reg-schema}]
     ["register blob fields" :admin (register-blobs "Blob%u" "[{field: \"doc\"}, {field: \"docs\", subjectKey: \"customer\", subjectField: \"account\"}]") {"s" blob-schema}]
     ["register them again" :admin (register-blobs "Blob%u" "[{field: \"doc\"}, {field: \"docs\", subjectKey: \"customer\", subjectField: \"account\"}]") {"s" blob-schema}]
     ["give a blob field a subject" :admin (register-blobs "Blob%u" "[{field: \"doc\", subjectKey: \"customer\", subjectField: \"account\"}, {field: \"docs\", subjectKey: \"customer\", subjectField: \"account\"}]") {"s" blob-schema}]
     ["change a blob field's subject" :admin (register-blobs "Blob%u" "[{field: \"doc\", subjectKey: \"customer\", subjectField: \"account\"}, {field: \"docs\", subjectKey: \"supplier\", subjectField: \"account\"}]") {"s" blob-schema}]
     ["drop a blob field's subject" :admin (register-blobs "Blob%u" "[{field: \"doc\", subjectKey: \"customer\", subjectField: \"account\"}, {field: \"docs\"}]") {"s" blob-schema}]
     ["a blob field the schema doesn't have" :admin (register-blobs "Bad%u" "[{field: \"nope\"}]") {"s" blob-schema}]
     ["an empty blob field" :admin (register-blobs "Bad%u" "[{field: \"\"}]") {"s" blob-schema}]
     ["a blob field twice" :admin (register-blobs "Bad%u" "[{field: \"doc\"}, {field: \"doc\"}]") {"s" blob-schema}]
     ["half a blob subject" :admin (register-blobs "Bad%u" "[{field: \"doc\", subjectKey: \"customer\"}]") {"s" blob-schema}]
     ["a blob subject field the schema doesn't have" :admin (register-blobs "Bad%u" "[{field: \"doc\", subjectKey: \"customer\", subjectField: \"nope\"}]") {"s" blob-schema}]
     ["a blob field with the reserved subject key" :admin (register-blobs "Bad%u" "[{field: \"doc\", subjectKey: \"secret\", subjectField: \"account\"}]") {"s" blob-schema}]
     ["a blob field that is sensitive" :admin (register-blobs "Bad%u" "[{field: \"note\"}]" "[{field: \"note\", subjectKey: \"customer\", subjectField: \"account\"}]") {"s" blob-schema}]
     ["a private blob field" :admin (register-blobs "PBlob%u" "[{field: \"doc\"}]" "[]" "[{field: \"doc\", kind: OWN}]") {"s" blob-schema}]
     ["a blob command type" :admin (str/replace (register-command "BlobCmd%u" "") "privateFields: []," "privateFields: [], blobFields: [{field: \"doc\"}],") {"s" blob-schema}]
     ["query events with blobs" :admin "{ queryEvents(boundedContext: \"banking\", eventTypes: [\"DocumentFiled\"]) { sequence payload blobs { field id sha256 size mediaType } } }"]
     ["query events with blobs as the reader" :reader "{ queryEvents(boundedContext: \"banking\", eventTypes: [\"DocumentFiled\"]) { sequence blobs { field id } } }"]
     ["register an event type as a reader" :reader (register-event "Bad%u" "[]" "[]" "[]" "") {"s" reg-schema}]
     ["register a command type" :admin (register-command "RegCmd%u" "requiresApproval: true, approvalRole: \"approver\", approvalDeadlineSeconds: 60,") {"s" reg-schema}]
     ["register it without approval" :admin (register-command "RegCmd%u" "requiresApproval: false,") {"s" reg-schema}]
     ["register it with a bad deadline" :admin (register-command "RegCmd%u" "requiresApproval: true, approvalDeadlineSeconds: 0,") {"s" reg-schema}]
     ["master keys without a key provider" :superadmin "{ masterKeys { provider version boundedContexts } }"]
     ["rotate a master key without a key provider" :superadmin "mutation { rotateMasterKey { provider } }"]
     ["master keys as an admin" :admin "{ masterKeys { provider } }"]
     ["forget a subject without a key" :admin "mutation { forgetSubject(boundedContext: \"banking\", subjectKey: \"customer\", subjectValue: \"c1\") { status } }"]
     ["forget a subject as a reader" :reader "mutation { forgetSubject(boundedContext: \"banking\", subjectKey: \"customer\", subjectValue: \"c1\") { status } }"]
     ["parked deliveries" :admin "{ parkedDeliveries(boundedContext: \"banking\") { id source kind identifier accessTokenId targetBoundedContext targetCommandType requestJson error attemptCount firstFailedAt lastFailedAt cursor } }"]
     ["parked deliveries after a cursor" :admin "{ parkedDeliveries(boundedContext: \"banking\", after: \"1767323045123456:p-ZC\") { id } }"]
     ["parked deliveries after a bad cursor" :admin "{ parkedDeliveries(boundedContext: \"banking\", after: \"nope\") { id } }"]
     ["parked deliveries as a reader" :reader "{ parkedDeliveries(boundedContext: \"banking\") { id } }"]
     ["discard a parked delivery" :admin "mutation { discardParkedDelivery(boundedContext: \"banking\", id: \"p-%u\") { id source kind identifier accessTokenId targetBoundedContext targetCommandType requestJson error attemptCount firstFailedAt lastFailedAt cursor } }"]
     ["discard it again" :admin "mutation { discardParkedDelivery(boundedContext: \"banking\", id: \"p-%u\") { id } }"]
     ["require approval of deposits" :sql "INSERT INTO bc_banking.command_approval_policies (command_type_name, approver_role, deadline_seconds, allow_self_approval) VALUES ('DepositMoney', NULL, NULL, false) ON CONFLICT DO NOTHING"]
     ["propose a deposit" :admin "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p) { accepted pendingApproval proposalId deduplicated triggeredEventSequences correlationId } }" {"p" "{\"amount\":4,\"account_id\":\"ap-%u\"}"}]
     ["propose a deposit with a key" :admin "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p, idempotencyKey: \"kp-%u\") { accepted pendingApproval proposalId } }" {"p" "{\"amount\":5,\"account_id\":\"rj-%u\"}"}]
     ["propose it again" :admin "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p, idempotencyKey: \"kp-%u\") { accepted pendingApproval proposalId } }" {"p" "{\"amount\":5,\"account_id\":\"rj-%u\"}"}]
     ["command proposals" :admin "{ commandProposals(boundedContext: \"banking\", status: PENDING) { id boundedContext commandTypeName payload status proposedBy createdAt expiresAt decidedAt decidedByRoleId rejectionReason rejectionKind commandId cursor } }"]
     ["command proposals of another type" :admin "{ commandProposals(boundedContext: \"banking\", commandTypeName: \"WithdrawMoney\") { id } }"]
     ["command proposals after a bad cursor" :admin "{ commandProposals(boundedContext: \"banking\", after: \"x\") { id } }"]
     ["approve one's own proposal" :admin "mutation { approveCommand(boundedContext: \"banking\", proposalId: \"%proposal(ap-%u)\") { accepted } }"]
     ["approve a proposal" :superadmin "mutation { approveCommand(boundedContext: \"banking\", proposalId: \"%proposal(ap-%u)\") { accepted rejectionReason rejectionKind triggeredEventSequences proposal { id boundedContext commandTypeName payload status proposedBy createdAt expiresAt decidedAt decidedByRoleId rejectionReason rejectionKind commandId cursor } } }"]
     ["approve it again" :superadmin "mutation { approveCommand(boundedContext: \"banking\", proposalId: \"%proposal(ap-%u)\") { accepted } }"]
     ["reject a proposal" :superadmin "mutation { rejectCommand(boundedContext: \"banking\", proposalId: \"%proposal(rj-%u)\", reason: \"no\") { accepted rejectionReason rejectionKind triggeredEventSequences proposal { id boundedContext commandTypeName payload status proposedBy createdAt expiresAt decidedAt decidedByRoleId rejectionReason rejectionKind commandId cursor } } }"]
     ["reject it again" :superadmin "mutation { rejectCommand(boundedContext: \"banking\", proposalId: \"%proposal(rj-%u)\") { accepted } }"]
     ["approve an unknown proposal" :superadmin "mutation { approveCommand(boundedContext: \"banking\", proposalId: \"nope\") { accepted } }"]
     ["approve without a caller" :anonymous "mutation { approveCommand(boundedContext: \"banking\", proposalId: \"nope\") { accepted } }"]
     ["deposits no longer need approval" :sql "DELETE FROM bc_banking.command_approval_policies WHERE command_type_name = 'DepositMoney'"]
     ["retry a parked delivery" :admin "mutation { retryParkedDelivery(boundedContext: \"banking\", id: \"rt-%u\") { identifier kind requestJson attemptCount error } }"]
     ["retry it again" :admin "mutation { retryParkedDelivery(boundedContext: \"banking\", id: \"rt-%u\") { identifier } }"]
     ["retry a delivery of an unknown type" :admin "mutation { retryParkedDelivery(boundedContext: \"banking\", id: \"route-other\") { identifier } }"]
     ["retry a trigger of an unknown token" :admin "mutation { retryParkedDelivery(boundedContext: \"banking\", id: \"trigger\") { identifier } }"]
     ["retry an external event" :admin "mutation { retryParkedDelivery(boundedContext: \"banking\", id: \"ev-%u\") { identifier requestJson } }"]
     ["retry an external event with a bad source" :admin "mutation { retryParkedDelivery(boundedContext: \"banking\", id: \"ev-bad\") { identifier } }"]
     ["retry an external event without a source" :admin "mutation { retryParkedDelivery(boundedContext: \"banking\", id: \"ev-nosrc\") { identifier } }"]
     ["retry a command trigger" :admin "mutation { retryParkedDelivery(boundedContext: \"banking\", id: \"tr-%u\") { identifier requestJson } }"]
     ["retry a command trigger off the schema" :admin "mutation { retryParkedDelivery(boundedContext: \"banking\", id: \"tr-bad\") { identifier } }"]
     ["parked deliveries after retries" :admin "{ parkedDeliveries(boundedContext: \"banking\") { identifier attemptCount error } }"]
     ["a subscription over POST" :admin "subscription { allEvents(boundedContext: \"banking\") { sequence } }"]
     ["register a projection" :admin (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"Proj%u\", schema: $s, consumedEventTypes: [\"MoneyDeposited\"], sync: false, ownerTagKey: \"account\") { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" proj-schema}]
     ["register it again" :admin (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"Proj%u\", schema: $s, consumedEventTypes: [\"MoneyDeposited\"], sync: false) { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" proj-schema}]
     ["register it with a capability" :admin (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"Proj%u\", schema: $s, consumedEventTypes: [\"MoneyDeposited\"], sync: false, requiresCapability: \"audit\") { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" proj-schema}]
     ["register it consuming a type with events" :admin (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"Proj%u\", schema: $s, consumedEventTypes: [\"MoneyDeposited\", \"MoneyWithdrawn\"], sync: false) { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" proj-schema}]
     ["register it with a new field" :admin (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"Proj%u\", schema: $s, consumedEventTypes: [\"MoneyDeposited\"], sync: false) { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" proj-schema-2}]
     ["register it with an incompatible schema" :admin (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"Proj%u\", schema: $s, consumedEventTypes: [\"MoneyDeposited\"], sync: false) { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" proj-schema-broken}]
     ["register a projection consuming a type twice" :admin (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"Dup%u\", schema: $s, consumedEventTypes: [\"MoneyDeposited\", \"MoneyDeposited\"], sync: false) { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" proj-schema}]
     ["register a projection of an unknown type" :admin (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"Unk%u\", schema: $s, consumedEventTypes: [\"Nope\"], sync: false) { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" proj-schema}]
     ["register a projection with a bad capability" :admin (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"Cap%u\", schema: $s, consumedEventTypes: [\"MoneyDeposited\"], sync: false, requiresCapability: \"Not Valid\") { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" proj-schema}]
     ["register a projection with an invalid schema" :admin (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"Bad%u\", schema: $s, consumedEventTypes: [\"MoneyDeposited\"], sync: false) { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" "{\"type\": 5}"}]
     ["register a sync projection of a type without events" :admin (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"Sync%u\", schema: $s, consumedEventTypes: [\"Reg%u\"], sync: true) { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" proj-schema}]
     ["register a projection as a reader" :reader (str "mutation($s: String!) { registerProjection(boundedContext: \"banking\", name: \"R%u\", schema: $s, consumedEventTypes: [], sync: false) { outcome projection { name schema schemaVersion consumedEventTypes { name } sync ownerTagKey requiresCapability caughtUpTo pendingRebuild { status } buildingRebuild { status } } rebuild { schema schemaVersion consumedEventTypes { name } sync caughtUpTo status } } }") {"s" proj-schema}]
     ["discard the staged projection rebuild" :admin "mutation { discardProjectionRebuild(boundedContext: \"banking\", name: \"Proj%u\") { schemaVersion status } }"]
     ["create a tenant" :superadmin (str "mutation { createBoundedContextFromTemplate(template: \"banking\", name: \"tn_%l\", roleId: \"" reader-id "\", level: WRITE, canReadSensitive: false) " context " }")]
     ["create it again" :superadmin (str "mutation { createBoundedContextFromTemplate(template: \"banking\", name: \"tn_%l\", roleId: \"" reader-id "\", level: WRITE, canReadSensitive: false) { name } }")]
     ["create a tenant of a tenant" :superadmin (str "mutation { createBoundedContextFromTemplate(template: \"tn_%l\", name: \"tt_%l\", roleId: \"" reader-id "\", level: READ, canReadSensitive: false) { name } }")]
     ["create a tenant of an unknown template" :superadmin (str "mutation { createBoundedContextFromTemplate(template: \"nope\", name: \"tx_%l\", roleId: \"" reader-id "\", level: READ, canReadSensitive: false) { name } }")]
     ["create a tenant for an unknown role" :superadmin "mutation { createBoundedContextFromTemplate(template: \"banking\", name: \"tx_%l\", roleId: \"nope\", level: READ, canReadSensitive: false) { name } }"]
     ["create a tenant with an invalid name" :superadmin (str "mutation { createBoundedContextFromTemplate(template: \"banking\", name: \"Bad\", roleId: \"" reader-id "\", level: READ, canReadSensitive: false) { name } }")]
     ["create a tenant as an admin" :admin (str "mutation { createBoundedContextFromTemplate(template: \"banking\", name: \"tx_%l\", roleId: \"" reader-id "\", level: READ, canReadSensitive: false) { name } }")]
     ["resync the tenant" :superadmin (str "mutation { resyncBoundedContextFromTemplate(boundedContext: \"tn_%l\") " context " }")]
     ["resync a context without a template" :superadmin "mutation { resyncBoundedContextFromTemplate(boundedContext: \"banking\") { name } }"]
     ["resync an unknown context" :superadmin "mutation { resyncBoundedContextFromTemplate(boundedContext: \"nope\") { name } }"]
     ["submit a command in the tenant" :reader "mutation($p: String!) { submitCommand(boundedContext: \"tn_%l\", commandTypeName: \"DepositMoney\", payload: $p) { accepted rejectionReason triggeredEventSequences } }" {"p" "{\"amount\":9,\"account_id\":\"t-1\"}"}]
     ["read the tenant's projection" :reader "{ projection(boundedContext: \"tn_%l\", name: \"AccountBalance\", key: \"t-1\") { __typename ... on tn_%l_AccountBalance { balance asOfSequence } } }"]
     ["revoke an unknown token" :admin "mutation { revokeToken(tokenId: \"nope\") { __typename } }"]
     ;; GraphqlLimits, at skilj's defaults.
     ["select eleven expensive fields" :admin (str "{ " (str/join " " (for [i (range 11)] (str "a" i ": countEvents(boundedContext: \"banking\", eventTypes: [])"))) " }")]
     ["select ten expensive fields" :admin (str "{ " (str/join " " (for [i (range 10)] (str "a" i ": countEvents(boundedContext: \"banking\", eventTypes: [])"))) " }")]
     ["spread a fragment of expensive fields" :reader "query A { boundedContexts { name } } query B { ...F ...F } fragment F on Query { a: countEvents(boundedContext: \"banking\", eventTypes: []) b: countEvents(boundedContext: \"banking\", eventTypes: []) c: countEvents(boundedContext: \"banking\", eventTypes: []) d: countEvents(boundedContext: \"banking\", eventTypes: []) e: countEvents(boundedContext: \"banking\", eventTypes: []) f: countEvents(boundedContext: \"banking\", eventTypes: []) }"]
     ["nest a query too deep" :anonymous (str (str/join (repeat 25 "{ a ")) (str/join (repeat 25 " }")))]
     ["nest a valid query too deep" :superadmin (str "{ boundedContexts " (str/join (repeat 12 "{ accessMappings { role ")) "{ name }" (str/join (repeat 12 " } }")) " }")]
     ["select too many fields" :reader (str "{ " (str/join " " (for [i (range 2001)] (str "f" i ": boundedContexts { name }"))) " }")]
     ["select too many fields, and too deep" :reader (str "{ " (str/join " " (repeat 2001 "x")) " " (str/join (repeat 25 "{ a ")) (str/join (repeat 25 " }")) " }")]
     ["select many __typename" :nobody (str "{ " (str/join " " (repeat 2001 "__typename")) " }")]
     ["send a fragment bomb" :admin (str "{ ...F0 }\n" (str/join (for [i (range 20)]
                                                                    (str "fragment F" i " on Query { "
                                                                         (if (= i 19) "__typename" (str/join (repeat 6 (str "...F" (inc i) " "))))
                                                                         " }\n"))))]
     ["send a fragment cycle" :anonymous "{ ...A } fragment A on Query { ...B } fragment B on Query { ...A }"]
     ["introspect nested too deep, anonymously" :anonymous (str "{ __schema { types " (str/join (repeat 12 "{ fields { type ")) "{ name }" (str/join (repeat 12 " } }")) " } }")]
     ["subscribe too deep over POST" :admin (str "subscription { allEvents(boundedContext: \"banking\") " (str/join (repeat 24 "{ a ")) (str/join (repeat 24 " }")) " }")]]))

(defn- ws-scenarios
  "[name steps-fn]: `(steps-fn post jwt)` gives the steps of a WebSocket
  scenario (see interop.graphql-ws/run), `post` writing to the same server
  as the admin, with `%u` in messages replaced by the server's value."
  []
  (let [init (fn [jwt] [:send {"type" "connection_init" "payload" {"Authorization" (str "Bearer " jwt)}}])
        sub (fn [id query] [:send {"type" "subscribe" "id" id "payload" {"query" query}}])
        deposit (fn [post account amount]
                  [:do #(post "mutation($p: String!) { submitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p) { accepted } }"
                              {"p" (json/write-str {"account_id" account "amount" amount})})])]
    [["all events, resumed and live"
      (fn [post jwt]
        [[:open "graphql-transport-ws"] (init jwt) [:recv 1]
         (sub "1" "subscription { allEvents(boundedContext: \"banking\", eventTypes: [\"MoneyDeposited\"]) { sequence payload blobs { id } } }")
         [:quiet 1000] (deposit post "ws-%u" 3) [:recv 1]
         [:send {"type" "complete" "id" "1"}] [:recv 1] [:close]])]
     ["events by type, filtered, from a sequence"
      (fn [post jwt]
        [[:open "graphql-transport-ws"] (init jwt) [:recv 1]
         (sub "a" "subscription { eventsByType(boundedContext: \"banking\", eventType: \"MoneyDeposited\", filters: [{field: \"account_id\", operator: EQUALS, value: \"acc-1\"}], fromSequence: -1) { sequence payload } }")
         [:recv 1]
         (sub "b" "subscription { eventsByType(boundedContext: \"banking\", eventType: \"MoneyDeposited\", filters: [{field: \"account_id\", operator: EQUALS, value: \"wf-%u\"}]) { payload } }")
         [:quiet 500] (deposit post "other-%u" 1) (deposit post "wf-%u" 2) [:recv 1] [:quiet 1500] [:close]])]
     ["projection updates"
      (fn [post jwt]
        [[:open "graphql-transport-ws"] (init jwt) [:recv 1]
         (sub "p" "subscription { projectionUpdates(boundedContext: \"banking\", name: \"AccountBalance\", key: \"wp-%u\") { __typename ... on banking_AccountBalance { balance asOfSequence } } }")
         [:recv 1] (deposit post "wp-%u" 5) [:recv 1] (deposit post "wp-%u" 6) [:recv 1] [:close]])]
     ["subscription errors"
      (fn [_ jwt]
        [[:open "graphql-transport-ws"] (init jwt) [:recv 1]
         (sub "1" "subscription { allEvents(boundedContext: \"banking\", eventTypes: [\"Nope\"]) { sequence } }") [:recv 2]
         (sub "2" "subscription { allEvents(boundedContext: \"banking\", fromSequence: 999999) { sequence } }") [:recv 2]
         (sub "3" "subscription { eventsByType(boundedContext: \"banking\", eventType: \"MoneyDeposited\", filters: [{field: \"nope\", operator: EQUALS, value: \"x\"}]) { sequence } }") [:recv 2]
         (sub "4" "subscription { allEvents(boundedContext: \"nowhere\") { sequence } }") [:recv 2]
         (sub "5" "{ boundedContexts { name } }") [:recv 2]
         (sub "6" "subscription { nope }") [:recv 2]
         (sub "7" (str "subscription { allEvents(boundedContext: \"banking\") " (str/join (repeat 24 "{ a ")) (str/join (repeat 24 " }")) " }")) [:recv 2]
         (sub "8" "subscription { ...A } fragment A on Subscription { ...B } fragment B on Subscription { ...A }") [:recv 2]
         [:close]])]
     ["an anonymous subscription"
      (fn [_ _]
        [[:open "graphql-transport-ws"] [:send {"type" "connection_init"}] [:recv 1]
         (sub "1" "subscription { allEvents(boundedContext: \"banking\") { sequence } }") [:recv 2] [:close]])]
     ["the older protocol"
      (fn [post jwt]
        [[:open "graphql-ws"] (init jwt) [:recv 1]
         [:send {"type" "start" "id" "1" "payload" {"query" "subscription { eventsByType(boundedContext: \"banking\", eventType: \"MoneyDeposited\", filters: [{field: \"account_id\", operator: EQUALS, value: \"wl-%u\"}]) { payload } }"}}]
         [:quiet 500] (deposit post "wl-%u" 4) [:recv 1] [:send {"type" "stop" "id" "1"}] [:recv 1] [:close]])]
     ["a grant revoked during a subscription"
      (fn [_ _ {:keys [as sign unique]}]
        (let [role-id (atom nil)]
          [[:do #(let [id (get-in (as :superadmin (str "mutation { createRole(name: \"wsr\", superadmin: false, externalSubject: \"wsr-" unique "\") { id } }") nil)
                                  ["data" "createRole" "id"])]
                   (reset! role-id id)
                   (as :superadmin (str "mutation { grantRoleAccessMapping(roleId: \"" id "\", boundedContext: \"banking\", level: READ, canReadSensitive: false) { level } }") nil))]
           [:open "graphql-transport-ws"] (init (sign (str "wsr-" unique))) [:recv 1]
           (sub "1" "subscription { allEvents(boundedContext: \"banking\") { sequence } }") [:quiet 500]
           [:do #(as :superadmin (str "mutation { revokeRoleAccessMapping(roleId: \"" @role-id "\", boundedContext: \"banking\") { status } }") nil)]
           [:recv 2] [:close]]))
      :env]
     ["ping" (fn [_ jwt] [[:open "graphql-transport-ws"] (init jwt) [:recv 1] [:send {"type" "ping"}] [:recv 1]
                          [:send {"type" "ping" "payload" {"x" 1}}] [:recv 1] [:close]])]
     ["subscribing before connection_init" (fn [_ _] [[:open "graphql-transport-ws"] (sub "1" "subscription { allEvents(boundedContext: \"banking\") { sequence } }") [:recv 1]])]
     ["a message that isn't JSON" (fn [_ _] [[:open "graphql-transport-ws"] [:send "{nope"] [:recv 1]])]
     ["an unknown message type" (fn [_ _] [[:open "graphql-transport-ws"] [:send {"type" "hello"}] [:recv 1]])]
     ["connection_init twice" (fn [_ jwt] [[:open "graphql-transport-ws"] (init jwt) [:recv 1] (init jwt) [:recv 1]])]
     ["a credential that doesn't verify" (fn [_ _] [[:open "graphql-transport-ws"] [:send {"type" "connection_init" "payload" {"Authorization" "Bearer nope"}}] [:recv 1]])]
     ["a malformed credential" (fn [_ _] [[:open "graphql-transport-ws"] [:send {"type" "connection_init" "payload" {"Authorization" "Basic x"}}] [:recv 1]])]
     ["no subprotocol" (fn [_ _] [[:open nil] [:recv 1]])]
     ["no connection_init" (fn [_ _] [[:open "graphql-transport-ws"] [:recv 1]])]]))

(defn- same-union-order
  "A `_service` answer with the projections listed in one order: skilj lists
  a union's members as Postgres returned the registrations."
  [x]
  (cond
    (map? x) (into (sorted-map) (map (fn [[k v]] [k (same-union-order v)])) x)
    (sequential? x) (mapv same-union-order x)
    (string? x) (str/replace x #"(union \w*ProjectionResult = )(.*)"
                             (fn [[_ head members]] (str head (str/join " | " (sort (str/split members #" \| "))))))
    :else x))

(defn- federated-cases
  "[name caller query variables operation-name] for servers that are
  federation subgraphs under the prefix `demo`, each `%u` as in `cases`."
  []
  (let [entities "query($r: [_Any!]!) { _entities(representations: $r) { __typename ... on Demobanking_AccountBalance { projectionKey balance asOfSequence } } }"
        balance (fn [k] {"__typename" "Demobanking_AccountBalance" "projectionKey" k})
        admin-token "demoCreateCommandToken(boundedContext: \"banking\", commandTypeName: \"DepositMoney\") { __typename status commandType { __typename name } }"]
    (concat
     (for [who [:anonymous :superadmin :nobody :reader :admin]]
       ["the published description" who "{ _service { sdl } }"])
     [["the description, aliased and named" :anonymous "query SubgraphIntrospectQuery { s: _service { text: sdl __typename } __typename }"]
      ["the description, by operation name" :anonymous "query A { demoEpoch } query B { _service { sdl } }" nil "B"]
      ["the description, twice" :anonymous "{ _service { a: sdl b: sdl } }"]
      ["the description, five times" :anonymous "{ _service { a: sdl b: sdl c: sdl d: sdl } }"]
      ["the description, too deep" :anonymous "{ _service { sdl { a { b } } } }"]
      ["the description, an expensive field" :anonymous "{ _service { queryEvents } }"]
      ["the description, an unknown field" :anonymous "{ _service { nope } }"]
      ["the description with another field, no caller" :anonymous "{ _service { sdl } __typename x: __typename }"]
      ["the caller's own schema" :superadmin "{ _service { sdl } demoBoundedContexts { name } }"]
      ["the caller's own schema" :admin "{ _service { sdl } demoProjections(boundedContext: \"banking\") { name } }"]
      ["the caller's own schema" :reader "{ _service { sdl } demoListPrivateFieldGrants(boundedContext: \"banking\") { id } }"]
      ["the caller's own schema" :nobody "{ s: _service { sdl } t: demoProjectionSchema(boundedContext: \"banking\", name: \"AccountBalance\") { name } }"]
      ["_service in a fragment, no caller" :anonymous "{ ...F } fragment F on Query { _service { sdl } }"]
      ["_service in a fragment" :reader "{ ...F } fragment F on Query { _service { sdl } }"]
      ["_service in a fragment with another field, no caller" :anonymous "{ ...F t: __typename } fragment F on Query { _service { sdl } }"]
      ["a nullable field refused next to another" :nobody "{ a: __typename t: demoProjectionSchema(boundedContext: \"banking\", name: \"AccountBalance\") { name } }"]
      ["a nullable field refused alone" :nobody "{ demoProjectionSchema(boundedContext: \"banking\", name: \"AccountBalance\") { name } }"]
      ["a required field refused next to another" :nobody "{ a: __typename demoListPrivateFieldGrants(boundedContext: \"banking\") { id } }"]
      ["two nullable fields refused" :nobody "{ a: demoProjectionSchema(boundedContext: \"banking\", name: \"A\") { name } b: demoProjectionSchema(boundedContext: \"banking\", name: \"B\") { name } }"]
      ["unprefixed root field" :superadmin "{ epoch }"]
      ["a root field near a name" :reader "{ demoEpok }"]
      ["the token union's member" :admin (str "mutation { " admin-token " }")]
      ["a submission" :admin "mutation($p: String!) { demoSubmitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p) { __typename accepted } }"
       {"p" "{\"account_id\":\"fed-%u\",\"amount\":5}"}]
      ["a projection with its key" :reader "{ demoProjection(boundedContext: \"banking\", name: \"AccountBalance\", key: \"acc-1\") { __typename ... on Demobanking_AccountBalance { projectionKey balance } } }"]
      ["a projection without a key" :reader "{ demoProjection(boundedContext: \"banking\", name: \"AccountBalance\") { ... on Demobanking_AccountBalance { projectionKey balance asOfSequence } } }"]
      ["entities" :reader entities {"r" [(balance "acc-2") (balance "acc-1") (balance "unseen") (balance "acc-2")]}]
      ["entities, none" :reader entities {"r" []}]
      ["entities, written in the query" :reader "{ _entities(representations: [{__typename: \"Demobanking_AccountBalance\", projectionKey: \"acc-1\", other: [1, 2.5, true, null, X]}]) { ... on Demobanking_AccountBalance { balance } } }"]
      ["entities, one of another type" :reader entities {"r" [(balance "acc-1") {"__typename" "DemoRole" "projectionKey" "x"}]}]
      ["entities, no type" :reader entities {"r" [{"projectionKey" "x"}]}]
      ["entities, no key" :reader entities {"r" [{"__typename" "Demobanking_AccountBalance"}]}]
      ["entities, a key that's a number" :reader entities {"r" [(balance 5)]}]
      ["entities, a type that's a number" :reader entities {"r" [{"__typename" 5 "projectionKey" "x"}]}]
      ["entities, a type that's an enum" :reader "{ _entities(representations: [{__typename: X, projectionKey: \"a\"}]) { __typename } }"]
      ["entities, not an object" :reader entities {"r" ["acc-1"]}]
      ["entities, at the cap" :reader "query($r: [_Any!]!) { _entities(representations: $r) { __typename } }" {"r" (vec (repeat 1000 (balance "acc-1")))}]
      ["entities, over the cap" :reader entities {"r" (vec (repeat 1001 (balance "acc-1")))}]
      ["entities, as the admin" :admin entities {"r" [(balance "acc-1")]}]
      ["entities, a superadmin without a grant" :superadmin "query($r: [_Any!]!) { _entities(representations: $r) { __typename } }"
       {"r" [{"__typename" "Democourses_CourseRoster" "projectionKey" "c"}]}]
      ["entities, no grant" :nobody "query($r: [_Any!]!) { _entities(representations: $r) { __typename } }" {"r" [(balance "acc-1")]}]
      ["entities, no caller" :anonymous "query($r: [_Any!]!) { _entities(representations: $r) { __typename } }" {"r" [(balance "acc-1")]}]
      ["expensive prefixed fields" :reader (str "{ " (str/join " " (for [i (range 11)] (str "a" i ": demoProjection(boundedContext: \"banking\", name: \"AccountBalance\") { __typename }"))) " }")]
      ["expensive unprefixed names" :reader (str "{ " (str/join " " (for [i (range 11)] (str "a" i ": projection"))) " }")]
      ["expensive entities" :reader (str "{ " (str/join " " (for [i (range 11)] (str "a" i ": _entities(representations: []) { __typename }"))) " }")]])))

(defn- federated-ws-scenarios []
  (let [init (fn [jwt] [:send {"type" "connection_init" "payload" {"Authorization" (str "Bearer " jwt)}}])
        sub (fn [id query] [:send {"type" "subscribe" "id" id "payload" {"query" query}}])]
    [["federated: projection updates"
      (fn [post jwt]
        [[:open "graphql-transport-ws"] (init jwt) [:recv 1]
         (sub "p" "subscription { demoProjectionUpdates(boundedContext: \"banking\", name: \"AccountBalance\", key: \"fp-%u\") { __typename ... on Demobanking_AccountBalance { projectionKey balance } } }")
         [:recv 1]
         [:do #(post "mutation($p: String!) { demoSubmitCommand(boundedContext: \"banking\", commandTypeName: \"DepositMoney\", payload: $p) { accepted } }"
                     {"p" "{\"account_id\":\"fp-%u\",\"amount\":5}"})]
         [:recv 1] [:close]])]
     ["federated: _service over a websocket"
      (fn [_ jwt] [[:open "graphql-transport-ws"] (init jwt) [:recv 1] (sub "s" "{ _service { sdl } }") [:recv 2] [:close]])]
     ["federated: _service over a websocket, no caller"
      (fn [_ _] [[:open "graphql-transport-ws"] [:send {"type" "connection_init"}] [:recv 1] (sub "s" "{ _service { sdl } }") [:recv 2] [:close]])]]))

(defn- written
  "What the servers wrote since the positions `at` (`{context sequence}`):
  the events of the admin and banking contexts, as type, payload, tags and
  origin, with ids and the per-server values masked."
  [ds at]
  (into {}
        (map (fn [[context after]]
               [context
                (mapv (fn [r]
                        (-> (str/join " | " [(:event_type_name r) (:payload r) (:tags r) (:origin_kind r)])
                            (str/replace #"[0-9a-f]{32}" "<id>")
                            (str/replace #"ZR|ZC" "%u")
                            (str/replace #"(ctx|tn|tt|tx)_z[rc]" "$1_%l")))
                      (db/query ds [(str "SELECT event_type_name, payload, tags::text AS tags, origin_kind FROM "
                                         (db/schema-ident context) ".events WHERE sequence > ? ORDER BY sequence")
                                    after]))]))
        at))

(defn- positions [ds]
  (into {} (map (fn [c] [c (:next_value (db/query-one ds [(str "SELECT next_value FROM " (db/schema-ident c) ".sequence")]))]))
        ["admin" "banking"]))

(defn -main [url rust-url skilj-dir secret]
  (let [source (slurp (str skilj-dir "/skilj-demo/src/bin/server.rs"))
        kid (demo-constant source "TEST_KID")
        issuer (demo-constant source "TEST_ISSUER")
        audience (demo-constant source "TEST_AUDIENCE")
        jwks (serve-jwks (demo-constant source "TEST_MODULUS_N") (demo-constant source "TEST_EXPONENT_E") kid)
        sign (signer (demo-constant source "TEST_PRIVATE_KEY_PEM") kid issuer audience)
        ;; The superadmin, claimed on the Rust server before skilj-clj starts.
        claimed (gs/post rust-url nil (str "mutation { createSuperadmin(bootstrapSecret: \"" secret "\", name: \"Super\","
                                           " externalSubject: \"conformance-superadmin\") { id } }"))
        _ (when (get claimed "errors") (throw (ex-info "couldn't claim the superadmin" claimed)))
        superadmin (sign "conformance-superadmin")
        app (skilj/start! {:database-url url :client-id "graphql-conformance" :background? false
                           :contexts {"banking" (update banking/context :event-types conj document-filed)}
                           :identity-provider {:jwks-url (:url jwks) :issuer issuer :audiences [audience]}})
        server (skilj/start-rest-server! app {:host "127.0.0.1"})
        clj-url (str "http://127.0.0.1:" (:port server) "/graphql")
        ;; Roles made through Rust: one with no grants, a reader of banking, and the
        ;; demo's admin of banking and courses.
        role-id (fn [subject] (get-in (gs/post rust-url superadmin (str "mutation { createRole(name: \"" subject "\", superadmin: false, externalSubject: \"" subject "\") { id } }"))
                                      ["data" "createRole" "id"]))
        _ (role-id "conformance-nobody")
        reader-id (role-id "conformance-reader")
        _ (gs/post rust-url superadmin (str "mutation { grantRoleAccessMapping(roleId: \"" reader-id "\", boundedContext: \"banking\", level: READ, canReadSensitive: false) { level } }"))
        ;; The superadmin approves proposals in banking.
        _ (gs/post rust-url superadmin (str "mutation { grantRoleAccessMapping(roleId: \"" (get-in claimed ["data" "createSuperadmin" "id"])
                                            "\", boundedContext: \"banking\", level: ADMIN, canReadSensitive: false) { level } }"))
        demo-admin (some (fn [{:strs [role]}] (when (str/starts-with? (get role "externalSubject") "dev-admin-") (get role "externalSubject")))
                         (mapcat #(get % "accessMappings")
                                 (get-in (gs/post rust-url superadmin "{ boundedContexts { name accessMappings { role { externalSubject } } } }")
                                         ["data" "boundedContexts"])))
        _ (doseq [[cmd account amount] [["DepositMoney" "acc-1" 100] ["DepositMoney" "acc-2" 7] ["WithdrawMoney" "acc-1" 30]]]
            (gs/post rust-url (sign demo-admin)
                     (str "mutation { submitCommand(boundedContext: \"banking\", commandTypeName: \"" cmd "\", payload: \"{\\\"account_id\\\":\\\"" account "\\\",\\\"amount\\\":" amount "}\") { accepted } }")))
        event-token (get-in (gs/post rust-url (sign demo-admin) "mutation { createExternalEventToken(boundedContext: \"banking\", eventTypeName: \"MoneyDeposited\") { id } }")
                            ["data" "createExternalEventToken" "id"])
        command-token (get-in (gs/post rust-url (sign demo-admin) "mutation { createCommandToken(boundedContext: \"banking\", commandTypeName: \"DepositMoney\") { id } }")
                              ["data" "createCommandToken" "id"])
        ;; Parked deliveries of every kind, one of each for each server to discard.
        _ (doseq [[id kind token target request]
                  [["route" "cross_context_route" nil "DepositMoney" {"account_id" "acc-9" "amount" 5}]
                   ["route-other" "cross_context_route" nil "Nope" {"account_id" "acc-9"}]
                   ["event-untyped" "external_event" nil nil {"payload" {"x" 1} "sourceContent" "raw"}]
                   ["trigger" "command_trigger" "no-such-token" nil {"payload" {"account_id" "acc-3"}}]
                   ["odd" "external_event" nil nil [1 2]]
                   ["p-ZR" "cross_context_route" nil "DepositMoney" {"account_id" "acc-8" "amount" 1}]
                   ["p-ZC" "cross_context_route" nil "DepositMoney" {"account_id" "acc-8" "amount" 1}]
                   ["rt-ZR" "cross_context_route" nil "DepositMoney" {"account_id" "acc-7" "amount" 3}]
                   ["rt-ZC" "cross_context_route" nil "DepositMoney" {"account_id" "acc-7" "amount" 3}]
                   ["ev-ZR" "external_event" event-token nil {"payload" {"account_id" "acc-6" "amount" 2} "sourceContent" "src" "correlationId" "c1"}]
                   ["ev-ZC" "external_event" event-token nil {"payload" {"account_id" "acc-6" "amount" 2} "sourceContent" "src" "correlationId" "c1"}]
                   ["ev-bad" "external_event" event-token nil {"payload" {"account_id" "acc-6" "amount" 2} "sourceContent" 5}]
                   ["ev-nosrc" "external_event" event-token nil {"payload" {"account_id" "acc-6" "amount" 2}}]
                   ["tr-ZR" "command_trigger" command-token nil {"payload" {"account_id" "acc-5" "amount" 2}}]
                   ["tr-ZC" "command_trigger" command-token nil {"payload" {"account_id" "acc-5" "amount" 2}}]
                   ["tr-bad" "command_trigger" command-token nil {"payload" {"account_id" "acc-5"}}]]]
            (db/execute! (:ds app) ["INSERT INTO bc_banking.parked_deliveries (id, source, kind, identifier, access_token_id,
                                     target_bounded_context, target_command_type, request_json, error, attempt_count,
                                     first_failed_at, last_failed_at) VALUES (?, 'conformance', ?, ?, ?, ?, ?, ?::jsonb,
                                     'it failed', 2, '2026-01-02T03:04:05.123456Z', '2026-01-03T00:00:00Z')"
                                    id kind id token (when target "banking") target (json/write-str request)]))
        ;; An event with a blob in a public and in a private field.
        _ (let [t (skilj/create-direct-creation-token! app "banking" "DocumentFiled")
                public (skilj/upload-blob! app "banking" "application/pdf" "public")
                private (skilj/upload-blob! app "banking" "text/plain" "private")]
            (skilj/create-direct-event! app (:credential t) {:payload {:id "d1" :doc public :hidden private}}))
        callers {:anonymous nil :superadmin superadmin :nobody (sign "conformance-nobody")
                 :reader (sign "conformance-reader") :admin (sign demo-admin)}
        ;; "direct" or "federated": that part only.
        part (System/getenv "CONFORMANCE_PART")
        failures (atom 0)
        compared-events (atom 0)
        report (fn [name same? a b]
                 (println (if same? "  same " "  DIFF ") name)
                 (when (and same? (System/getenv "SHOW_ANSWERS"))
                   (println "    " (let [x (pr-str a)] (subs x 0 (min 300 (count x))))))
                 (when-not same?
                   (when (System/getenv "SHOW_DIFFS") (println "    all of rust:" (pr-str a)))
                   (swap! failures inc)
                   (let [[path x y] (first-difference a b [])]
                     (println "    at" (pr-str path))
                     (println "    rust:   " (let [s (pr-str x)] (subs s 0 (min 700 (count s)))))
                     (println "    clojure:" (let [s (pr-str y)] (subs s 0 (min 700 (count s)))))
                     (when-let [errs (and (map? b) (get b "errors"))]
                       (println "    clojure errors:" (let [s (pr-str errs)] (subs s 0 (min 700 (count s)))))))))]
    (try
      (when (not= "federated" part)
      (doseq [[who jwt] callers]
        (let [rust (normalise-sdl (gs/sdl rust-url jwt))
              clj (normalise-sdl (gs/sdl clj-url jwt))]
          (report (str "schema of " (name who)) (= rust clj) rust clj)))
      (doseq [[n who query vars] (cases reader-id (get-in claimed ["data" "createSuperadmin" "id"]))
              :when (if (= :sql who) (do (db/execute! (:ds app) [query]) false) true)]
        (let [;; %proposal(marker) is the id of the proposal whose payload holds
              ;; the marker (with %u replaced).
              proposal-of (fn [q unique]
                            (str/replace q #"%proposal\(([^)]*)\)"
                                         (fn [[_ marker]]
                                           (str (:id (first (db/query (:ds app) ["SELECT id FROM bc_banking.command_proposals
                                                                                  WHERE payload LIKE ? ORDER BY created_at DESC"
                                                                                 (str "%" (str/replace marker "%u" unique) "%")])))))))
              answer (fn [url unique]
                       (-> (gs/post url (callers who) (-> query (proposal-of unique) (str/replace "%u" unique)
                                                          (str/replace "%l" (str/lower-case unique)))
                                    (some-> vars json/write-str (str/replace "%u" unique) json/read-str))
                           ;; Both servers' values: they share the database, so either
                           ;; may list what the other wrote.
                           json/write-str (str/replace #"ZR|ZC" "%u") (str/replace #"(ctx|tn|tt|tx)_z[rc]" "$1_%l")
                           json/read-str mask (->> (errors-in-path-order query nil))))
              ds (:ds app)
              before (positions ds)
              rust (answer rust-url "ZR")
              between (positions ds)
              clj (answer clj-url "ZC")
              rust-wrote (written ds before)
              ;; What Rust wrote is counted from `before` up to `between`.
              rust-wrote (into {} (map (fn [[c evs]] [c (vec (take (- (between c) (before c)) evs))])) rust-wrote)
              clj-wrote (written ds between)]
          (report (str (name who) ": " n) (= rust clj) rust clj)
          (swap! compared-events + (reduce + (map count (vals clj-wrote))))
          (when (not= rust-wrote clj-wrote)
            (report (str (name who) ": " n " - events written") false rust-wrote clj-wrote))))
      ;; WebSocket scenarios, server by server.
      (doseq [[n steps-fn env?] (ws-scenarios)]
        (let [transcript (fn [url unique]
                           (let [post (fn [q vars] (gs/post url (callers :admin) q
                                                            (some-> vars json/write-str (str/replace "%u" unique) json/read-str)))
                                 steps (mapv (fn [[op arg :as step]]
                                               (if (and (= :send op) (some? arg))
                                                 [:send (str/replace (if (string? arg) arg (json/write-str arg)) "%u" unique)]
                                                 step))
                                             (if env?
                                               (steps-fn post (get callers :admin)
                                                         {:unique unique :sign sign
                                                          :as (fn [who q vars] (gs/post url (callers who) q vars))})
                                               (steps-fn post (get callers :admin))))]
                             (->> (ws/run (str/replace url #"^http" "ws") steps)
                                  json/write-str
                                  (#(str/replace % #"ZR|ZC" "%u"))
                                  json/read-str
                                  ws-mask)))
              rust (transcript rust-url "ZR")
              clj (transcript clj-url "ZC")]
          (report (str "websocket: " n) (= rust clj) rust clj)))
      ;; A body over max_request_body_bytes, answered before authentication.
      (let [raw (fn [url size]
                  (let [body (str "{\"query\":\"{ __typename }\",\"x\":\"" (apply str (repeat (- size 33) "x")) "\"}")
                        r (.send (java.net.http.HttpClient/newHttpClient)
                                 (-> (java.net.http.HttpRequest/newBuilder (java.net.URI/create url))
                                     (.header "content-type" "application/json")
                                     (.header "authorization" "Bearer not-a-jwt")
                                     (.POST (java.net.http.HttpRequest$BodyPublishers/ofString body))
                                     (.build))
                                 (java.net.http.HttpResponse$BodyHandlers/ofString))]
                    [(count body) (.statusCode r) (first (.allValues (.headers r) "content-type")) (.body r)]))]
        (doseq [size [(* 2 1024 1024) (inc (* 2 1024 1024))]]
          (let [rust (raw rust-url size) clj (raw clj-url size)]
            (report (str "a body of " size " bytes") (= rust clj) rust clj))))
      ;; What each server copied into its tenant.
      (doseq [table ["event_types" "command_types" "projections" "projection_consumed_event_types"
                     "command_approval_policies"]]
        (let [rows (fn [unique]
                     (vec (sort (map (fn [r] (-> (into (sorted-map) (map (fn [[k v]] [k (if (instance? org.postgresql.util.PGobject v)
                                                                                           (.getValue ^org.postgresql.util.PGobject v) v)]))
                                                     (dissoc r :schedule_position :caught_up_to))
                                               pr-str (str/replace #"ZR|ZC" "%u")))
                                     (db/query (:ds app) [(str "SELECT * FROM bc_tn_" (str/lower-case unique) "." table)])))))
              rust (rows "ZR") clj (rows "ZC")]
          (report (str "tenant rows in " table) (= rust clj) rust clj)))
      ;; The registrations each server stored, row by row.
      (doseq [[table column] [["event_types" "name"] ["command_types" "name"]
                              ["command_approval_policies" "command_type_name"] ["command_proposals" "payload"]
                              ["projections" "name"]]]
        (let [rows (fn [unique]
                     (mapv (fn [r] (-> (into (sorted-map) (map (fn [[k v]] [k (if (instance? org.postgresql.util.PGobject v)
                                                                                         (.getValue ^org.postgresql.util.PGobject v)
                                                                                         v)]))
                                             (dissoc r :schedule_position :id :created_at :metadata_created_at
                                                     :decided_at :command_external_id))
                                       pr-str (str/replace unique "%u")))
                           (db/query (:ds app) [(str "SELECT * FROM bc_banking." table " WHERE " column
                                                     " LIKE ? ORDER BY " column) (str "%" unique "%")])))
              rust (rows "ZR") clj (rows "ZC")]
          (report (str "rows stored in " table) (= rust clj) rust clj))))
      ;; Both as federation subgraphs under one prefix, on the same database.
      (when-let [fed-rust (when (not= "direct" part) (System/getenv "RUST_FEDERATED_URL"))]
        (let [fed-app (skilj/start! {:database-url url :client-id "graphql-conformance" :background? false
                                     :contexts {"banking" (update banking/context :event-types conj document-filed)}
                                     :identity-provider {:jwks-url (:url jwks) :issuer issuer :audiences [audience]}
                                     :graphql-federation {:prefix "demo" :publish ["banking" "courses"]}})
              fed-server (skilj/start-rest-server! fed-app {:host "127.0.0.1"})
              fed-clj (str "http://127.0.0.1:" (:port fed-server) "/graphql")
              answer (fn [to unique [_ who query vars op]]
                       (-> (gs/post to (callers who) query (some-> vars json/write-str (str/replace "%u" unique) json/read-str) op)
                           json/write-str (str/replace #"ZR|ZC" "%u") json/read-str mask same-union-order
                           (->> (errors-in-path-order query op))))]
          (try
            (doseq [[who jwt] callers]
              (let [rust (normalise-sdl (gs/sdl fed-rust jwt)) clj (normalise-sdl (gs/sdl fed-clj jwt))]
                (report (str "federated schema of " (name who)) (= rust clj) rust clj)))
            (doseq [[n who :as c] (federated-cases)]
              (let [rust (answer fed-rust "ZR" c) clj (answer fed-clj "ZC" c)]
                (report (str "federated, " (name who) ": " n) (= rust clj) rust clj)))
            (let [{:strs [data]} (gs/post fed-clj nil "{ _service { sdl } }")]
              (report "federation-sdl is what _service answers" (= (get-in data ["_service" "sdl"]) (skilj/federation-sdl fed-app))
                      (get-in data ["_service" "sdl"]) (skilj/federation-sdl fed-app)))
            (doseq [[n steps-fn] (federated-ws-scenarios)]
              (let [transcript (fn [to unique]
                                 (let [fill #(some-> % json/write-str (str/replace "%u" unique) json/read-str)
                                       post (fn [q vars] (gs/post to (callers :admin) q (fill vars)))]
                                   (-> (ws/run (str/replace to #"^http" "ws")
                                         (mapv (fn [[op arg :as step]] (if (= :send op) [:send (json/write-str (fill arg))] step))
                                               (steps-fn post (callers :admin))))
                                       json/write-str (str/replace #"ZR|ZC" "%u") json/read-str ws-mask same-union-order)))
                    rust (transcript fed-rust "ZR") clj (transcript fed-clj "ZC")]
                (report (str "websocket: " n) (= rust clj) rust clj)))
            (finally
              ((:stop fed-server))
              (skilj/stop! fed-app)))))
      (finally
        ((:stop server))
        (skilj/stop! app)
        ((:stop jwks))))
    (println @compared-events "events written by skilj-clj compared with skilj's")
    (println @failures "differ")
    (System/exit (if (zero? @failures) 0 1))))
