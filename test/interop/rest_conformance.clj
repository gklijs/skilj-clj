(ns interop.rest-conformance
  "Sends the same REST requests to a skilj (Rust) server and to skilj-clj's
  REST surface on the same database, and compares the answers: status, and
  body, with the values that may legitimately differ (sequences, generated
  ids) masked. Run by scripts/rest-conformance.sh.

    clojure -M:test -m interop.rest-conformance <database-url> <rust base url>

  A request body or header may hold `%u`, replaced by a value unique to each
  server (so a create isn't answered as the other server's redelivery), and
  replaced back in the answer before comparing."
  (:require [clojure.string :as str]
            [interop.banking :as banking]
            [skilj.core :as skilj]
            [skilj.json :as json])
  (:import (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)))

(def ^:private client (HttpClient/newHttpClient))

(defn- send! [base {:keys [method path headers body]}]
  (let [b (-> (HttpRequest/newBuilder (URI/create (str base path)))
              (.method method (if body
                                (HttpRequest$BodyPublishers/ofString body)
                                (HttpRequest$BodyPublishers/noBody))))]
    (doseq [[k v] headers] (.header b k v))
    (let [r (.send client (.build b) (HttpResponse$BodyHandlers/ofString))]
      {:status (.statusCode r)
       :content-type (some-> (.orElse (.firstValue (.headers r) "content-type") nil)
                             (str/split #";") first)
       :body (.body r)})))

(def ^:private masked #{"sequence" "triggeredEventSequences" "correlationId" "nextCursor" "epoch" "id" "$blob" "sha256"})

(defn- mask [x]
  (cond
    (map? x) (into (sorted-map) (map (fn [[k v]] [k (if (and (masked k) (some? v)) "<masked>" (mask v))])) x)
    (sequential? x) (mapv mask x)
    :else x))

(defn- normalise [{:keys [status content-type body]} unique exact?]
  (let [body (if exact? (or body "") (str/replace (or body "") unique "%u"))]
    {:status status
     :content-type content-type
     :body (if (= "application/json" content-type) ((if exact? identity mask) (json/read-str body)) body)}))

(defn- fill [request unique]
  (let [f #(some-> % (str/replace "%u" unique))]
    (-> request
        (update :body f)
        (update :headers #(into {} (map (fn [[k v]] [k (f v)])) %)))))

(defn- bearer [token] {"authorization" (str "Bearer " (:credential token)) "content-type" "application/json"})

(defn- json-post [path token body & {:as headers}]
  {:method "POST" :path path :headers (merge (bearer token) headers) :body (json/write-ordered body)})

(defn- cases [{:keys [deposit withdraw external direct-denied direct revoked external-denied]}]
  (let [trigger "/v1/commands/trigger"
        deposit-of (fn [account amount] {"payload" {"account_id" account "amount" amount}})]
    [["missing credential" {:method "POST" :path trigger :headers {"content-type" "application/json"}
                            :body "{\"payload\":{}}"}]
     ["malformed credential" {:method "POST" :path trigger
                              :headers {"authorization" "Bearer abc" "content-type" "application/json"} :body "{}"}]
     ["not a bearer" {:method "POST" :path trigger :headers {"authorization" "Basic abc.def"} :body "{}"}]
     ["empty secret" {:method "POST" :path trigger :headers {"authorization" "Bearer abc."} :body "{}"}]
     ["unknown token" {:method "POST" :path trigger :headers {"authorization" "Bearer abc.def"
                                                              "content-type" "application/json"}
                       :body "{\"payload\":{}}"}]
     ["wrong secret" (json-post trigger (assoc deposit :credential (str (:id deposit) ".nope")) (deposit-of "a" 1))]
     ["wrong kind of token" (json-post trigger external (deposit-of "a" 1))]
     ["revoked token" (json-post trigger revoked (deposit-of "a" 1))]
     ["trigger accepted" (json-post trigger deposit (deposit-of "acc-%u" 10))]
     ["trigger rejected" (json-post trigger withdraw (deposit-of "empty-%u" 5))]
     ["trigger with a key" (json-post trigger deposit (deposit-of "acc-%u" 1) "Idempotency-Key" "key-%u")]
     ["trigger repeating the key" (json-post trigger deposit (deposit-of "acc-%u" 1) "Idempotency-Key" "key-%u")]
     ["reserved idempotency key" (json-post trigger deposit (deposit-of "a" 1) "Idempotency-Key" "skilj-deadline:x")]
     ["overlong idempotency key" (json-post trigger deposit (deposit-of "a" 1)
                                            "Idempotency-Key" (apply str (repeat 256 "k")))]
     ["payload off the schema" (json-post trigger deposit {"payload" {"account_id" "a"}})]
     ["overlong correlation id" (json-post trigger deposit (assoc (deposit-of "a" 1) "correlationId"
                                                                  (apply str (repeat 201 "c"))))]
     ["no payload" (json-post trigger deposit {"correlationId" "x"})]
     ["payload of the wrong type" (json-post trigger deposit {"payload" {"account_id" "a" "amount" "1"}})]
     ["correlation id of the wrong type" (json-post trigger deposit (assoc (deposit-of "a" 1) "correlationId" 7))]
     ["no content type" {:method "POST" :path trigger :headers {"authorization" (str "Bearer " (:credential deposit))}
                         :body "{\"payload\":{}}"}]
     ["not JSON" {:method "POST" :path trigger :headers (bearer deposit) :body "{not json"}]
     ["empty body" {:method "POST" :path trigger :headers (bearer deposit) :body ""}]
     ["a JSON array" {:method "POST" :path trigger :headers (bearer deposit) :body "[]"}]
     ["a trailing comma" {:method "POST" :path trigger :headers (bearer deposit) :body "{\"payload\":1,}"}]
     ["trailing characters" {:method "POST" :path trigger :headers (bearer deposit) :body "{\"payload\":1} x"}]
     ["a bad literal" {:method "POST" :path trigger :headers (bearer deposit) :body "{\"payload\":nul}"}]
     ["an unterminated string" {:method "POST" :path trigger :headers (bearer deposit) :body "{\"payload\":\"abc"}]
     ["a missing colon" {:method "POST" :path trigger :headers (bearer deposit) :body "{\"payload\" 1}"}]
     ["a bad number" {:method "POST" :path trigger :headers (bearer deposit) :body "{\"payload\":01}"}]
     ["a cut-off object" {:method "POST" :path trigger :headers (bearer deposit) :body "{\"payload\":{\"a\":1"}]
     ["a multi-line body missing its payload" {:method "POST" :path trigger :headers (bearer deposit)
                                               :body "{\n  \"correlationId\": \"x\"\n}\n"}]
     ["a JSON string" {:method "POST" :path trigger :headers (bearer deposit) :body "\"x\""}]
     ["an array too short" {:method "POST" :path trigger :headers (bearer deposit) :body "[{\"account_id\":\"a\"}]"}]
     ["an array with a wrong element" {:method "POST" :path trigger :headers (bearer deposit) :body "[1, 2]"}]
     ["an array too long" {:method "POST" :path trigger :headers (bearer deposit) :body "[1, null, null, 4]"}]
     ["a type error before the missing field" {:method "POST" :path trigger :headers (bearer deposit)
                                               :body "{\"causationId\":[1],\"x\":1}"}]
     ["a batch item missing its source"
      (json-post "/v1/events/external/batch" external {"events" [{"payload" 1 "sourceContent" "r"} {"payload" 1}]})]
     ["a batch item with a wrong type"
      (json-post "/v1/commands/trigger/batch" deposit {"commands" [{"payload" 1 "idempotencyKey" 5}]})]
     ["a cursor that isn't an object"
      (json-post "/v1/events/external" external {"payload" 1 "sourceContent" "r" "dedupe" "p:1"})]
     ["a stop flag that isn't a boolean"
      (json-post "/v1/commands/trigger/batch" deposit {"commands" [] "stopAtFirstFailure" "yes"})]
     ["a fractional amount" (json-post trigger deposit {"payload" {"account_id" "a" "amount" 1.5}})]
     ["escapes in the body" {:method "POST" :path trigger :headers (bearer deposit)
                             :body "{\"payload\":{\"account_id\":\"\\u00e9-%u\",\"amount\":1}}"}]
     ["GET on a POST route" {:method "GET" :path trigger :headers (bearer deposit)}]
     ["unknown route" {:method "POST" :path "/v1/nope" :headers (bearer deposit) :body "{}"}]
     ["dry run accepted" (json-post "/v1/commands/dry-run" deposit (deposit-of "a" 1))]
     ["dry run rejected" (json-post "/v1/commands/dry-run" withdraw (deposit-of "empty-%u" 5))]
     ["dry run off the schema" (json-post "/v1/commands/dry-run" withdraw {"payload" {}})]
     ["trigger batch" (json-post "/v1/commands/trigger/batch" deposit
                                 {"commands" [(deposit-of "b-%u" 1)
                                              {"payload" {"account_id" "b"}}
                                              (assoc (deposit-of "b-%u" 2) "idempotencyKey" "skilj-approval:x")
                                              (assoc (deposit-of "b-%u" 3) "idempotencyKey" "bk-%u")
                                              (assoc (deposit-of "b-%u" 3) "idempotencyKey" "bk-%u")]})]
     ["trigger batch stopping at the first failure"
      (json-post "/v1/commands/trigger/batch" withdraw
                 {"stopAtFirstFailure" true
                  "commands" [(deposit-of "s-%u" 1) {"payload" {}} (deposit-of "s-%u" 1)]})]
     ["trigger batch too large" (json-post "/v1/commands/trigger/batch" deposit
                                           {"commands" (vec (repeat 101 (deposit-of "a" 1)))})]
     ["trigger body too large"
      (let [base "{\"payload\":{\"account_id\":\"a\",\"amount\":1}}"
            pad (- (inc (* 2 1024 1024)) (count base))]
        {:method "POST" :path trigger :headers (bearer deposit)
         :body (str base (apply str (repeat pad " ")))})]
     ["trigger recursion limit"
      {:method "POST" :path trigger :headers (bearer deposit)
       :body (str (apply str (repeat 128 "[")) (apply str (repeat 128 "]")))}]
     ["empty trigger batch" (json-post "/v1/commands/trigger/batch" deposit {"commands" []})]
     ["external event" (json-post "/v1/events/external" external
                                  (assoc (deposit-of "x-%u" 1) "sourceContent" "raw" "sourceContext" "t:0:1"
                                         "dedupe" {"partitionKey" "p-%u" "sequence" 5}))]
     ["external event redelivered" (json-post "/v1/events/external" external
                                              (assoc (deposit-of "x-%u" 1) "sourceContent" "raw"
                                                     "dedupe" {"partitionKey" "p-%u" "sequence" 4}))]
     ["external event with a key" (json-post "/v1/events/external" external
                                             (assoc (deposit-of "x-%u" 1) "sourceContent" "raw")
                                             "Idempotency-Key" "m-%u")]
     ["external event repeating the key" (json-post "/v1/events/external" external
                                                    (assoc (deposit-of "x-%u" 1) "sourceContent" "raw")
                                                    "Idempotency-Key" "m-%u")]
     ["external event: a cursor wins over the header"
      (json-post "/v1/events/external" external
                 (assoc (deposit-of "x-%u" 1) "sourceContent" "raw" "dedupe" {"partitionKey" "p-%u" "sequence" 3})
                 "Idempotency-Key" "skilj-deadline:ignored")]
     ["external event without its source" (json-post "/v1/events/external" external (deposit-of "x" 1))]
     ["external event off the schema" (json-post "/v1/events/external" external
                                                 {"payload" {} "sourceContent" "raw"})]
     ["external event with half a cursor" (json-post "/v1/events/external" external
                                                     (assoc (deposit-of "x" 1) "sourceContent" "raw"
                                                            "dedupe" {"partitionKey" "p"}))]
     ["external event the type doesn't take" (json-post "/v1/events/external" external-denied
                                                        (assoc (deposit-of "x" 1) "sourceContent" "raw"))]
     ["external event batch"
      (json-post "/v1/events/external/batch" external
                 {"events" [(assoc (deposit-of "eb-%u" 1) "sourceContent" "r" "dedupe" {"partitionKey" "q-%u" "sequence" 1})
                            (assoc (deposit-of "eb-%u" 1) "sourceContent" "r" "dedupe" {"partitionKey" "q-%u" "sequence" 1})
                            {"payload" {} "sourceContent" "r"}
                            (assoc (deposit-of "eb-%u" 1) "sourceContent" "r" "idempotencyKey" "skilj-deadline:x")
                            (assoc (deposit-of "eb-%u" 2) "sourceContent" "r" "idempotencyKey" "ek-%u"
                                   "dedupe" {"partitionKey" "q-%u" "sequence" 2})]})]
     ["external event batch stopping at the first failure"
      (json-post "/v1/events/external/batch" external
                 {"stopAtFirstFailure" true
                  "events" [(assoc (deposit-of "es-%u" 1) "sourceContent" "r")
                            (assoc (deposit-of "es-%u" 1) "sourceContent" "r" "idempotencyKey" "skilj-approval:x")
                            {"payload" {} "sourceContent" "r"}]})]
     ["parked external event" (json-post "/v1/parked-deliveries" external
                                         {"source" "kafka" "kind" "external_event" "identifier" "m-%u" "error" "boom"
                                          "attemptCount" 3 "firstFailedAt" "2026-12-20T10:00:00Z"
                                          "request" (assoc (deposit-of "pk-%u" 1) "sourceContent" "raw")})]
     ["parked again" (json-post "/v1/parked-deliveries" external
                                {"source" "kafka" "kind" "external_event" "identifier" "m-%u" "error" "boom again"
                                 "attemptCount" 4 "firstFailedAt" "2026-12-20T10:00:00+01:00"
                                 "request" (assoc (deposit-of "pk-%u" 1) "sourceContent" "raw")})]
     ["parked command trigger" (json-post "/v1/parked-deliveries" deposit
                                          {"source" "nats" "kind" "command_trigger" "identifier" "c-%u" "error" "e"
                                           "attemptCount" 1 "firstFailedAt" "2026-12-20T10:00:00.5Z"
                                           "request" (deposit-of "pk-%u" 1) "idempotencyKey" "pk-%u"})]
     ["parked with an unknown kind" (json-post "/v1/parked-deliveries" external
                                               {"source" "s" "kind" "deadline" "identifier" "i" "error" "e"
                                                "attemptCount" 1 "firstFailedAt" "2026-12-20T10:00:00Z" "request" {}})]
     ["parked with a huge attempt count" (json-post "/v1/parked-deliveries" external
                                                    {"source" "s" "kind" "external_event" "identifier" "i" "error" "e"
                                                     "attemptCount" 5000000000 "firstFailedAt" "2026-12-20T10:00:00Z"
                                                     "request" {}})]
     ["parked with a bad time" (json-post "/v1/parked-deliveries" external
                                          {"source" "s" "kind" "external_event" "identifier" "i" "error" "e"
                                           "attemptCount" 1 "firstFailedAt" "yesterday" "request" {}})]
     ["parked with a numeric time" (json-post "/v1/parked-deliveries" external
                                              {"source" "s" "kind" "external_event" "identifier" "i" "error" "e"
                                               "attemptCount" 1 "firstFailedAt" 5 "request" {}})]
     ["parked request missing its source" (json-post "/v1/parked-deliveries" external
                                                     {"source" "s" "kind" "external_event" "identifier" "i" "error" "e"
                                                      "attemptCount" 1 "firstFailedAt" "2026-12-20T10:00:00Z"
                                                      "request" (deposit-of "a" 1)})]
     ["parked request with a wrong type" (json-post "/v1/parked-deliveries" external
                                                    {"source" "s" "kind" "external_event" "identifier" "i" "error" "e"
                                                     "attemptCount" 1 "firstFailedAt" "2026-12-20T10:00:00Z"
                                                     "request" (assoc (deposit-of "a" 1) "sourceContent" 5)})]
     ["parked with a key and a cursor" (json-post "/v1/parked-deliveries" external
                                                  {"source" "s" "kind" "external_event" "identifier" "i" "error" "e"
                                                   "attemptCount" 1 "firstFailedAt" "2026-12-20T10:00:00Z"
                                                   "idempotencyKey" "k"
                                                   "request" (assoc (deposit-of "a" 1) "sourceContent" "r"
                                                                    "dedupe" {"partitionKey" "p" "sequence" 1})})]
     ["parked with a reserved key" (json-post "/v1/parked-deliveries" deposit
                                              {"source" "s" "kind" "command_trigger" "identifier" "i" "error" "e"
                                               "attemptCount" 1 "firstFailedAt" "2026-12-20T10:00:00Z"
                                               "idempotencyKey" "skilj-deadline:x" "request" (deposit-of "a" 1)})]
     ["parked trigger with an event token" (json-post "/v1/parked-deliveries" external
                                                      {"source" "s" "kind" "command_trigger" "identifier" "i" "error" "e"
                                                       "attemptCount" 1 "firstFailedAt" "2026-12-20T10:00:00Z"
                                                       "request" (deposit-of "a" 1)})]
     ["parked for a type that doesn't take it" (json-post "/v1/parked-deliveries" external-denied
                                                          {"source" "s" "kind" "external_event" "identifier" "i"
                                                           "error" "e" "attemptCount" 1
                                                           "firstFailedAt" "2026-12-20T10:00:00Z"
                                                           "request" (assoc (deposit-of "a" 1) "sourceContent" "r")})]
     ["direct event" (json-post "/v1/events/direct" direct (deposit-of "d-%u" 1))]
     ["direct event the type doesn't take" (json-post "/v1/events/direct" direct-denied (deposit-of "d" 1))]
     ["direct event off the schema" (json-post "/v1/events/direct" direct {"payload" {"amount" 1}})]]))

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

(defn- get-req [path token]
  {:method "GET" :path path :headers {"authorization" (str "Bearer " (:credential token))}})

(defn- read-cases
  "Reads, compared exactly: no write happens between the two servers'
  answers. A consume moves its token's cursor, so each server gets a token
  of its own, minted alike."
  [app]
  (let [mint (fn [type & [opts]] (skilj/create-event-read-token! app "banking" type (or opts {})))
        reader (mint "MoneyDeposited")
        denied (mint "MoneyWithdrawn")
        pair (fn [& [opts]] {"r1" (mint "MoneyDeposited" opts) "c1" (mint "MoneyDeposited" opts)})
        per-server (fn [tokens f] (fn [unique] (f (tokens unique))))
        events "/v1/events"
        latest (skilj/latest-sequence app "banking")
        ]
    (concat
     (for [[n q] [["all events" ""]
                  ["a filter" "?filter=amount:greater_than:5"]
                  ["two filters" "?filter=amount:less_than:5&filter=account_id:is_like:acc-%25"]
                  ["an in filter" "?filter=amount:in:1,10"]
                  ["a contains filter" "?filter=account_id:contains:-r"]
                  ["a filter on an unknown field" "?filter=nope:equals:1"]
                  ["an operator the field doesn't take" "?filter=amount:contains:1"]
                  ["a malformed filter" "?filter=amount"]
                  ["an unknown operator" "?filter=amount:bigger:1"]
                  ["after a sequence" "?after=2"]
                  ["after a sequence with a plus" "?after=%2B2"]
                  ["after that isn't a cursor" "?after=abc"]
                  ["after naming no epoch" "?after=2@"]
                  ["after in another epoch" "?after=2@other-epoch"]
                  ["after past the latest" "?after=100000"]
                  ["an epoch that changed" "?epoch=other-epoch"]
                  ["up to a sequence" "?upToSequence=3"]
                  ["up to something else" "?upToSequence=x"]
                  ["a correlation id nobody used" "?correlationId=nobody"]
                  ["unknown parameters" "?foo=bar&after=1&after=0"]]]
       [(str "fetch: " n) (get-req (str events q) reader) true])
     [["fetch: a type that doesn't allow reads" (get-req events denied) true]
      ["fetch: with a command token" (assoc (get-req events reader) :headers
                                            {"authorization" "Bearer abc.def"}) true]
      ["tags" (get-req "/v1/events/tags?key=account" reader) true]
      ["tags with a prefix and a limit" (get-req "/v1/events/tags?key=account&prefix=acc-&limit=2" reader) true]
      ["tags without a key" (get-req "/v1/events/tags" reader) true]
      ["tags with a bad limit" (get-req "/v1/events/tags?key=account&limit=-1" reader) true]
      ["tags of an unused key" (get-req "/v1/events/tags?key=nope" reader) true]
      ["tags a type doesn't allow" (get-req "/v1/events/tags?key=account" denied) true]]
     (let [auto (pair) manual (pair) latest-pair (pair {:start-from :latest})
           at (pair {:start-from :at-sequence :start-at-sequence 3})
           consume (fn [tokens q] (per-server tokens #(get-req (str "/v1/events/consume" q) %)))
           ack (fn [tokens body] (per-server tokens #(json-post "/v1/events/consume/ack" % body)))]
       [["consume: the first call names no mode" (consume auto "") true]
        ["consume: a mode that doesn't exist" (consume auto "?mode=sometimes") true]
        ["consume: auto, first call" (consume auto "?mode=auto&filter=amount:greater_than:1") true]
        ["consume: auto, again" (consume auto "") true]
        ["consume: auto, restating the mode" (consume auto "?mode=auto") true]
        ["consume: auto, switching mode" (consume auto "?mode=manual") true]
        ["ack: an auto cursor" (ack auto {"sequence" 1}) true]
        ["ack: no cursor yet" (ack manual {"sequence" 1}) true]
        ["consume: manual, first call" (consume manual "?mode=manual") true]
        ["consume: manual, while claimed" (consume manual "") true]
        ["ack: in another epoch" (ack manual {"sequence" 2 "epoch" "other"}) true]
        ["ack: manual" (ack manual {"sequence" 2}) true]
        ["ack: going back" (ack manual {"sequence" 1}) true]
        ["ack: without a sequence" (ack manual {"epoch" "x"}) true]
        ["consume: manual, after the ack" (consume manual "") true]
        ["consume: from the latest" (consume latest-pair "?mode=auto") true]
        ["consume: from a sequence" (consume at "?mode=auto") true]])
     [["consume: a type that doesn't allow reads" (get-req "/v1/events/consume?mode=auto" denied) true]])))

(def ^:private ref-schema
  {"type" "object" "properties" {"$blob" {"type" "string"} "sha256" {"type" "string"} "size" {"type" "integer"}
                                 "media_type" {"type" "string"}}})

(def ^:private document-filed
  {:name "DocumentFiled"
   :schema {"type" "object" "properties" {"id" {"type" "string"} "customer" {"type" "string"}
                                          "doc" ref-schema "scan" ref-schema "note" {"type" "string"}}}
   :tag-mappings [{:key "document" :field "id"}]
   :blob-fields [{:field "doc"} {:field "scan" :subject-key "customer" :subject-field "customer"}]
   :direct-creation-allowed true :event-read-allowed true})

(defn- blob-cases
  "The blob routes. A blob is each server's own, so a case naming one is a
  function of the server: `refs` maps it to the reference that server's
  upload answered."
  [{:keys [direct deposit revoked]} file reader refs]
  (let [upload (fn [token & {:keys [query type body path]}]
                 {:method "POST" :path (str (or path "/v1/blobs/banking") query)
                  :headers (cond-> {"authorization" (str "Bearer " (:credential token))}
                             (not= :none type) (assoc "content-type" (or type "application/pdf")))
                  :body (or body "%PDF bytes")})
        own (fn [f] (fn [unique] (fill (f (refs unique)) unique)))
        filed (fn [payload] (json-post "/v1/events/direct" file {"payload" payload}))
        download (fn [token id & [path]] {:method "GET" :path (or path (str "/v1/blobs/banking/" id))
                                          :headers (if token {"authorization" (str "Bearer " (:credential token))} {})})]
    [["blob: upload" (upload file)]
     ["blob: upload with a command token of a type without blob fields" (upload deposit)]
     ["blob: upload without a credential" {:method "POST" :path "/v1/blobs/banking" :body "x"}]
     ["blob: upload with a malformed credential" (assoc-in (upload file) [:headers "authorization"] "Bearer abc")]
     ["blob: upload with an unknown token" (assoc-in (upload file) [:headers "authorization"] "Bearer abc.def")]
     ["blob: upload with a JWT and no identity provider"
      (assoc-in (upload file) [:headers "authorization"] "Bearer a.b.c")]
     ["blob: upload with an event read token" (upload reader)]
     ["blob: upload with a revoked token" (upload revoked)]
     ["blob: upload to an unknown bounded context" (upload file :path "/v1/blobs/nope")]
     ["blob: upload without a content type" (upload file :type :none)]
     ["blob: upload for a subject no field declares" (upload file :query "?subjectKey=supplier&subjectValue=s1")]
     ["blob: upload with half a subject" (upload file :query "?subjectKey=customer")]
     ["blob: upload for the reserved subject key" (upload file :query "?subjectKey=secret&subjectValue=s1")]
     ["blob: upload for a subject with a control character" (upload file :query "?subjectKey=customer&subjectValue=a%0Ab")]
     ["blob: upload for a subject without a key provider" (upload file :query "?subjectKey=customer&subjectValue=c1")]
     ["blob: upload, empty" (upload file :body "")]
     ["blob: GET on the upload route" {:method "GET" :path "/v1/blobs/banking"}]
     ["blob: a reference to a blob nobody uploaded"
      (filed {"id" "d" "doc" {"$blob" "nope" "sha256" "ab" "size" 1 "media_type" "application/pdf"}})]
     ["blob: a malformed reference" (filed {"id" "d" "doc" {"$blob" "nope"}})]
     ["blob: a reference in an undeclared field" (filed {"id" "d" "note" "n" "doc" nil "extra" {"$blob" "x"}})]
     ["blob: a reference with another size" (own #(filed {"id" "d" "doc" (assoc % "size" 99)}))]
     ["blob: a reference whose subject differs" (own #(filed {"id" "d" "customer" "c1" "scan" %}))]
     ["blob: not referenced yet, so nobody's to read" (own #(download reader (get % "$blob")))]
     ["blob: an event referencing it" (own #(filed {"id" "d-%u" "doc" %}))]
     ["blob: read through an event read token" (own #(download reader (get % "$blob")))]
     ["blob: read without a credential" (own #(download nil (get % "$blob")))]
     ["blob: read with a writing token" (own #(download file (get % "$blob")))]
     ["blob: read from an unknown bounded context" (own #(download reader nil (str "/v1/blobs/nope/" (get % "$blob"))))]
     ["blob: read a blob that doesn't exist" (download reader "nope")]
     ["blob: a path too long" (download reader nil "/v1/blobs/banking/a/b")]
     ["blob: POST on the read route" (own #(assoc (download reader (get % "$blob")) :method "POST"))]]))

(defn -main [url rust-base]
  (let [context (-> banking/context
                    (assoc-in [:event-types 0 :direct-creation-allowed] true)
                    (assoc-in [:event-types 0 :event-read-allowed] true)
                    (update :event-types conj document-filed))
        app (skilj/start! {:database-url url :client-id "rest-conformance" :background? false
                           :contexts {"banking" context}})
        server (skilj/start-rest-server! app {:host "127.0.0.1"})
        clj-base (str "http://127.0.0.1:" (:port server))
        tokens {:deposit (skilj/create-command-token! app "banking" "DepositMoney")
                :withdraw (skilj/create-command-token! app "banking" "WithdrawMoney")
                :external (skilj/create-external-event-token! app "banking" "MoneyDeposited")
                :external-denied (skilj/create-external-event-token! app "banking" "MoneyWithdrawn")
                :direct (skilj/create-direct-creation-token! app "banking" "MoneyDeposited")
                :direct-denied (skilj/create-direct-creation-token! app "banking" "MoneyWithdrawn")
                :revoked (let [t (skilj/create-command-token! app "banking" "DepositMoney")]
                           (skilj/revoke-token! app (:id t))
                           t)}
        read-cases (read-cases app)
        file (skilj/create-direct-creation-token! app "banking" "DocumentFiled")
        file-reader (skilj/create-event-read-token! app "banking" "DocumentFiled")
        own-upload (fn [base] (json/read-str (:body (send! base {:method "POST" :path "/v1/blobs/banking"
                                                                 :headers {"authorization" (str "Bearer " (:credential file))
                                                                           "content-type" "application/pdf"}
                                                                 :body "%PDF own"}))))
        refs {"r1" (own-upload rust-base) "c1" (own-upload clj-base)}
        results (for [[n request exact?] (concat (cases tokens) read-cases
                                                 (blob-cases tokens file file-reader refs))]
                  (let [for-server (fn [unique] (if (fn? request) (request unique) (fill request unique)))
                        rust (normalise (send! rust-base (for-server "r1")) "r1" exact?)
                        clj (normalise (send! clj-base (for-server "c1")) "c1" exact?)]
                    [n (= rust clj) rust clj]))
        failures (remove second (doall results))]
    (doseq [[n same? rust clj] results]
      (println (if same? "  same " "  DIFF ") (:status rust) n (if (and (map? (:body rust)) (contains? (:body rust) "events")) (str "(" (count (get (:body rust) "events")) " events)") ""))
      (when-not same?
        (let [[path a b] (first-difference rust clj [])]
          (println "    at" (pr-str path))
          (println "    rust:   " (let [x (pr-str a)] (subs x 0 (min 600 (count x)))))
          (println "    clojure:" (let [x (pr-str b)] (subs x 0 (min 600 (count x))))))))
    (println (count results) "requests," (count failures) "differ")
    ((:stop server))
    (skilj/stop! app)
    (System/exit (if (empty? failures) 0 1))))
