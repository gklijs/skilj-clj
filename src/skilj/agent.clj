(ns skilj.agent
  "The agent endpoint (skilj's `Skilj::agent_router`, docs/architecture.md
  §263; the spec's `AgentToolCall`): the command types marked
  `:agent-callable` (see `skilj.agent-tools`) as tools an AI agent calls over
  MCP's Streamable HTTP transport, at `POST /v1/mcp`. One JSON-RPC message
  per request, answered with JSON: no SSE stream, no session.

  Every request is authenticated on its own, before its body is parsed, with
  one of two bearer credentials. A JWT names a Role, which sees and calls the
  marked commands it may submit, authorized as GraphQL's `submitCommand`. A
  command token sees and calls its own command type, when that also allows
  REST triggering, authorized as `POST /v1/commands/trigger`. A tool the
  caller can't see doesn't exist for its calls either.

  With a `:url`, the endpoint's public one, it also serves the OAuth
  protected-resource metadata (RFC 9728) naming the identity provider's
  issuer, and accepts only JWTs whose audience is that URL."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.tools.logging :as log]
            [skilj.access :as access]
            [skilj.agent-tools :as tools]
            [skilj.db :as db]
            [skilj.json :as json]
            [skilj.rest.body :as body]
            [skilj.tokens :as tokens]))

(def path "/v1/mcp")
(def metadata-path "Where the protected-resource metadata is served." "/.well-known/oauth-protected-resource/v1/mcp")

;; --- configuration -------------------------------------------------------------------

(def ^:private default-ports {"https" 443 "http" 80 "ftp" 21 "ws" 80 "wss" 443})

(defn- percent-encode
  "The characters a URL parser (WHATWG) percent-encodes in a path."
  [^String s]
  (let [sb (StringBuilder.)]
    (doseq [b (.getBytes s "UTF-8")
            :let [c (bit-and (long b) 0xff)]]
      (if (or (<= c 0x20) (>= c 0x7f) (#{\" \# \< \> \? \^ \` \{ \}} (char c)))
        (.append sb (format "%%%02X" c))
        (.append sb (char c))))
    (str sb)))

(defn- normal-path
  "A path without `.` and `..` segments, percent-encoded."
  [p]
  (let [segments (str/split (str/replace (subs p 1) "\\" "/") #"/" -1)
        dots #(str/replace (str/lower-case %) "%2e" ".")
        end (dec (count segments))]
    (->> (map-indexed vector segments)
         (reduce (fn [acc [i s]]
                   (case (dots s)
                     ".." (cond-> (if (seq acc) (pop acc) acc) (= i end) (conj ""))
                     "." (cond-> acc (= i end) (conj ""))
                     (conj acc (percent-encode s))))
                 [])
         (str/join "/")
         (str "/"))))

(defn- canonical-ipv4? [s]
  (let [parts (str/split s #"\." -1)]
    (and (= 4 (count parts))
         (every? #(and (re-matches #"0|[1-9][0-9]{0,2}" %)
                       (<= (Integer/parseInt %) 255))
                 parts))))

(defn- ends-in-a-number? [labels]
  (boolean (re-matches #"[0-9]+|0[xX][0-9A-Fa-f]*" (peek labels))))

(defn- allowed-ascii-host-char? [ch]
  (let [c (int ch)]
    (or (<= (int \A) c (int \Z))
        (<= (int \a) c (int \z))
        (<= (int \0) c (int \9))
        (= c (int \.))
        (= c (int \_))
        (= c (int \-)))))

(defn- parse-ipv6-side [part allow-ipv4?]
  (if (= "" part)
    []
    (let [parts (str/split part #":" -1)
          last-idx (dec (count parts))]
      (when-not (some #(= "" %) parts)
        (loop [i 0 acc []]
          (if (= i (count parts))
            acc
            (let [piece (nth parts i)]
              (if (and allow-ipv4? (= i last-idx) (str/includes? piece "."))
                (when (canonical-ipv4? piece)
                  (let [[a b c d] (map #(Integer/parseInt %) (str/split piece #"\." -1))]
                    (recur (inc i)
                           (conj acc
                                 (bit-or (bit-shift-left a 8) b)
                                 (bit-or (bit-shift-left c 8) d)))))
                (when (re-matches #"[0-9A-Fa-f]{1,4}" piece)
                  (recur (inc i) (conj acc (Integer/parseInt piece 16))))))))))))

(defn- parse-ipv6 [s]
  (when-not (str/includes? s ":::")
    (let [halves (str/split s #"::" -1)]
      (case (count halves)
        1 (let [groups (parse-ipv6-side (first halves) true)]
            (when (and groups (= 8 (count groups))) groups))
        2 (let [left (parse-ipv6-side (first halves) false)
                right (parse-ipv6-side (second halves) true)]
            (when (and left right (< (+ (count left) (count right)) 8))
              (into (into left (repeat (- 8 (count left) (count right)) 0)) right)))
        nil))))

(defn- format-ipv6 [groups]
  (let [[best-start best-len]
        (loop [i 0 cur-start nil cur-len 0 best-start -1 best-len 0]
          (cond
            (= i 8) (if (> cur-len best-len) [cur-start cur-len] [best-start best-len])
            (zero? (nth groups i)) (recur (inc i) (or cur-start i) (inc cur-len) best-start best-len)
            (> cur-len best-len) (recur (inc i) nil 0 cur-start cur-len)
            :else (recur (inc i) nil 0 best-start best-len)))
        hex #(Integer/toHexString %)]
    (if (>= best-len 2)
      (str (str/join ":" (map hex (subvec groups 0 best-start)))
           "::"
           (str/join ":" (map hex (subvec groups (+ best-start best-len)))))
      (str/join ":" (map hex groups)))))

(defn- normalize-ipv6 [host]
  (when (and (str/starts-with? host "[") (str/ends-with? host "]"))
    (some-> (subs host 1 (dec (count host)))
            parse-ipv6
            format-ipv6
            (->> (format "[%s]")))))

(defn- normalize-host [host]
  (cond
    (nil? host) nil
    (str/starts-with? host "[") (normalize-ipv6 host)
    (or (empty? host)
        (some (fn [ch] (and (< (int ch) 128) (not (allowed-ascii-host-char? ch)))) host)) nil
    :else
    (when-let [ascii (try (java.net.IDN/toASCII host)
                          (catch IllegalArgumentException _ nil))]
      (when (and (seq ascii) (every? allowed-ascii-host-char? ascii))
        (let [lower (str/lower-case ascii)
              raw-labels (str/split lower #"\." -1)
              labels (if (and (> (count raw-labels) 1) (= "" (peek raw-labels)))
                       (pop raw-labels)
                       raw-labels)]
          (when (and (every? (fn [label]
                               (and (seq label)
                                    (not (str/starts-with? label "-"))
                                    (not (str/ends-with? label "-"))))
                             labels)
                     (or (not (ends-in-a-number? labels))
                         (canonical-ipv4? lower)))
            lower))))))

(defn- normalize-port [scheme port-num]
  (when (and port-num (not= port-num (default-ports scheme)))
    (str port-num)))

(defn- url-problem
  "Why `url` can't be the endpoint's public URL (skilj's
  `check_endpoint_url`), or nil. The text itself is the metadata's resource
  and the audience a JWT must carry, so it has to be in its normal form."
  [url]
  (let [[_ scheme authority raw-path query fragment]
        (re-matches #"(?s)([A-Za-z][A-Za-z0-9+.-]*)://([^/?#\\]*)([^?#]*)(\?[^#]*)?(#.*)?" url)
        [_ user-info host port] (some->> authority (re-matches #"(?s)(?:(.*)@)?(\[[0-9A-Fa-f:.]+\]|[^\[\]:@\s<>^|%]+)(?::(\d*))?"))
        host' (normalize-host host)
        port-num (when (seq port) (bigint port))]
    (cond
      (nil? host') "isn't an absolute URL"
      (and port-num (not (<= 1 port-num 65535))) "has a port outside 1..65535"
      :else
      (let [scheme' (str/lower-case scheme)
            port' (normalize-port scheme' port-num)
            path' (if (= "" raw-path) "/" (normal-path raw-path))
            normal (str scheme' "://" (when user-info (str user-info "@")) host' (when port' (str ":" port'))
                        path' query fragment)]
        (cond
          (not= normal url) (str "isn't in its normal form; write it as " (json/write-str normal))
          query "has a query; it must have none"
          fragment "has a fragment; it must have none"
          user-info "has user information; it must have none"
          (and (= "http" scheme') (not (#{"localhost" "127.0.0.1" "[::1]"} host')))
          "is plain http to a host other than localhost, 127.0.0.1 or [::1]; it must be https"
          (not (#{"http" "https"} scheme')) (str "has the scheme " (json/write-str scheme') "; it must be https")
          (not (str/ends-with? path' path))
          (str "must end with " path ", the path the endpoint is served at, with no trailing slash"))))))

(defn options
  "`start!`'s `:agent-endpoint` checked: nil when the endpoint is off, else
  `{:url ..}`, the url nil without OAuth discovery. Throws
  `:agent-endpoint-url-invalid` or `:agent-endpoint-needs-identity-provider`."
  [agent-endpoint identity-provider]
  (let [fail (fn [error msg] (throw (ex-info msg {:skilj/error error})))
        config (cond (true? agent-endpoint) {}
                     (or (nil? agent-endpoint) (false? agent-endpoint)) nil
                     (and (map? agent-endpoint) (empty? (dissoc agent-endpoint :url))) agent-endpoint
                     :else (fail :invalid-config ":agent-endpoint is true, or {:url \"https://..\"}"))
        url (:url config)]
    (when config
      (when (some? url)
        (when-let [problem (if (string? url) (url-problem url) "isn't a string")]
          (fail :agent-endpoint-url-invalid (str "the :agent-endpoint :url " (pr-str url) " " problem)))
        (when-not identity-provider
          (fail :agent-endpoint-needs-identity-provider
                (str "the :agent-endpoint has a :url but there is no :identity-provider: the protected-resource metadata"
                     " names the identity provider's issuer as the authorization server"))))
      {:url url})))

(defn endpoint-refusals
  "Every refusal of `start!`'s `:agent-endpoint` (skilj's
  `agent_endpoint_url_refusals`): a url agents can't be sent to, and a url
  without an identity provider to name as its authorization server, each
  `{:code :message :fields}`."
  [agent-endpoint identity-provider]
  (let [needs-identity-provider
        {:code :agent-endpoint-needs-identity-provider :fields []
         :message (str "the :agent-endpoint has a :url but there is no :identity-provider: the protected-resource"
                       " metadata names the identity provider's issuer as the authorization server")}]
    (try
      (let [{:keys [url]} (options agent-endpoint true)]
        (when (and (some? url) (not identity-provider)) [needs-identity-provider]))
      (catch clojure.lang.ExceptionInfo e
        (let [code (:skilj/error (ex-data e))]
          (cond-> [{:code code :fields [] :message (ex-message e)}]
            (and (= :agent-endpoint-url-invalid code) (not identity-provider)) (conj needs-identity-provider)))))))

;; --- the protocol --------------------------------------------------------------------

(def ^:private protocol-versions
  "The MCP revisions served, newest first."
  ["2025-11-25" "2025-06-18" "2025-03-26" "2024-11-05"])

(def ^:private instructions
  (str "Each tool submits one command of a skilj application. The arguments are {payload, idempotency_key?}: payload"
       " follows the tool's schema. An accepted command answers outcome \"accepted\" with the sequences of the events it"
       " appended. A command the application rejects answers isError with outcome \"rejected\", a kind and a reason: the"
       " tool's description lists the kinds it may reject with, so you can tell how to recover (change the payload, or"
       " tell the user). A command that needs approval answers outcome \"pending_approval\" with a proposal_id: a person"
       " approves it later; don't submit it again. Pass an idempotency_key you choose, and reuse the same key when you"
       " retry the same command after a failure or a timeout: an accepted command is then not applied twice"
       " (deduplicated: true). Only accepted commands are remembered under a key, for a limited time; a rejected one is"
       " decided again on retry. Use a new key for a new command. Any other isError result is a refusal with a code (the"
       " payload doesn't match the schema, the grant doesn't cover it, ...). A CommandToken caller can use a tool only"
       " when the command type also allows REST triggering."))

(def ^:private version
  (delay (or (when-let [r (io/resource "META-INF/maven/io.github.gklijs/skilj-clj/pom.properties")]
               (with-open [in (io/input-stream r)]
                 (.getProperty (doto (java.util.Properties.) (.load in)) "version")))
             "dev")))

(defn- success [id result] {"jsonrpc" "2.0" "id" id "result" result})
(defn- rpc-error [id code message] {"jsonrpc" "2.0" "id" id "error" {"code" code "message" message}})

(defn- tool-result [error? structured]
  {"content" [{"type" "text" "text" (json/write-pretty structured)}] "structuredContent" structured "isError" error?})

(defn- invalid-params [message] (throw (ex-info message {::invalid-params message})))

;; --- what a caller sees --------------------------------------------------------------

(defn- marked
  "The marked command `command` of the declaration that dispatches
  `context`: its own, or for a tenant its template's."
  [engine context command]
  (let [declares (if (contains? (:contexts engine) context)
                   context
                   (:dispatch_template (db/query-one (:ds engine) ["SELECT dispatch_template FROM bounded_contexts WHERE name = ?"
                                                                   context])))]
    (filter #(and (= declares (:bounded-context %)) (or (nil? command) (= command (:name %))))
            (:agent-tools engine))))

(defn- required-role [engine {:keys [bounded-context name]}]
  (some #(when (= name (:name %)) (:required-role %)) (get-in engine [:contexts bounded-context :command-types])))

(defn- stored-commands
  "The command types stored in `context`: name to whether it allows REST
  triggering."
  [engine context]
  (into {} (map (juxt :name :rest_trigger_allowed))
        (db/query (:ds engine) [(str "SELECT name, rest_trigger_allowed FROM " (db/schema-ident context) ".command_types")])))

(defn- visible
  "Marked command `m` as the tool of `context`, or nil when a tenant's name
  makes the tool's name invalid."
  [context m grant]
  (let [tool (tools/tool-name context (:name m))]
    (if (tools/valid-tool-name? tool)
      {:tool tool :context context :command (:name m) :grant grant
       :definition (assoc (:definition m) "name" tool)}
      (log/warn "skilj: agent tool" tool "is left out: its name, made from a tenant's name, isn't a valid tool name"))))

(defn- role-tools [engine role context command grant]
  (when (#{:write :admin} (:level grant))
    (when-let [candidates (seq (filter #(contains? #{nil (:name role)} (required-role engine %))
                                       (marked engine context command)))]
      (let [stored (stored-commands engine context)]
        (keep #(when (contains? stored (:name %)) (visible context % grant)) candidates)))))

(defn- visible-tools
  "The tools the caller may use, sorted by name; with `asked`, only the one
  of that name."
  [engine {:keys [role token]} asked]
  (if token
    (let [{:keys [bounded-context command-type]} token]
      (when (or (nil? asked) (= asked (tools/tool-name bounded-context command-type)))
        (when-let [[m] (seq (marked engine bounded-context command-type))]
          (when (get (stored-commands engine bounded-context) command-type)
            (some-> (visible bounded-context m nil) vector)))))
    (if asked
      (when-let [[context command] (tools/split-tool-name asked)]
        (when-let [grant (access/grant (:ds engine) (:id role) context)]
          (role-tools engine role context command grant)))
      (sort-by :tool (mapcat #(role-tools engine role (:bounded-context %) nil %)
                             (access/grants-of-role (:ds engine) (:id role)))))))

;; --- calling a tool ------------------------------------------------------------------

(def ^:private internal-codes
  "Codes whose errors have a detail only the log gets."
  #{"database_error" "migration_error" "commit_outcome_unknown" "blob_store_error"})

(defn- failure
  "The result a call that didn't get to an outcome answers: skilj's refusal
  with its code, message, hint and guide, or for anything internal no more
  than that it failed."
  [tool ^Throwable t]
  (let [data (ex-data t)]
    (tool-result
     true
     (if-not (or (:skilj/error data) (:skilj.graphql/code data) (instance? java.sql.SQLException t))
       (do (log/error t "skilj: agent tool" tool "failed")
           {"error" "the tool failed with an internal error"})
       (let [[code message] (if (instance? java.sql.SQLException t)
                              ["database_error"]
                              ((requiring-resolve 'skilj.graphql/error-of) t))
             {:keys [hint guide]} (@@(requiring-resolve 'skilj.rest/guidance) code)]
         (if (internal-codes code)
           (do (log/error t "skilj: agent tool" tool "failed")
               {"error" "internal error" "code" code})
           (cond-> {"error" message "code" code}
             hint (assoc "hint" hint)
             guide (assoc "guide" guide))))))))

(defn- submit! [engine {:keys [role token]} {:keys [context command grant]} payload key]
  (if token
    (do ((requiring-resolve 'skilj.graphql.resolvers/reserved-key!) key)
        ((requiring-resolve 'skilj.core/trigger!) engine (:credential token) payload {:idempotency-key key}))
    ((requiring-resolve 'skilj.graphql.resolvers/submit-for-role!)
     {:engine engine} role grant context
     {"commandTypeName" command "payload" (json/write-str payload) "idempotencyKey" key})))

(defn- call-tool [engine caller {:keys [tool] :as visible} arguments]
  (let [payload (get arguments "payload")
        key (get arguments "idempotency_key")]
    (when-not (map? payload)
      (invalid-params (str tool ": payload is required, a JSON object following the tool's schema")))
    (when-not (or (nil? key) (string? key))
      (invalid-params (str tool ": idempotency_key is a string when present")))
    (try
      (let [{:keys [outcome events sequences kind reason proposal-id] :as result}
            (submit! engine caller visible payload key)]
        (case outcome
          :accepted (tool-result false {"outcome" "accepted" "deduplicated" false
                                        "triggered_event_sequences" (mapv :sequence events)
                                        "correlation_id" (get-in result [:command :metadata :correlation-id])})
          :deduplicated (tool-result false {"outcome" "accepted" "deduplicated" true
                                            "triggered_event_sequences" (vec sequences)})
          :pending-approval (tool-result false {"outcome" "pending_approval" "proposal_id" proposal-id})
          :rejected (tool-result true {"outcome" "rejected" "kind" kind "reason" reason "error" reason})))
      (catch Throwable t (failure tool t)))))

(defn- tools-call [engine caller params]
  (let [asked (get params "name")
        _ (when-not (string? asked) (invalid-params "tools/call needs the tool's name"))
        tool (or (first (visible-tools engine caller asked))
                 (invalid-params (str "unknown tool " asked "; this server offers no tools")))
        arguments (get params "arguments")]
    (when-not (or (nil? arguments) (map? arguments))
      (invalid-params (str "the arguments of " asked " are a JSON object")))
    (call-tool engine caller tool arguments)))

(defn- answer
  "The answer to one JSON-RPC message (a map), or nil for a notification or
  a response, which get none."
  [engine caller message]
  (let [{:strs [id method params]} message
        params (when (map? params) params)]
    (cond
      (not (string? method))
      (when-not (or (contains? message "result") (contains? message "error"))
        (rpc-error id -32600 "invalid request: no method"))
      (not (contains? message "id")) nil
      :else
      (case method
        "initialize" (success id {"protocolVersion" (or (some #{(get params "protocolVersion")} protocol-versions)
                                                         (first protocol-versions))
                                  "capabilities" {"tools" {}}
                                  "serverInfo" {"name" "skilj-agent-tools" "version" @version}
                                  "instructions" instructions})
        "ping" (success id {})
        "tools/list" (success id {"tools" (mapv :definition (visible-tools engine caller nil))})
        "tools/call" (try (success id (tools-call engine caller params))
                          (catch clojure.lang.ExceptionInfo e
                            (if-let [message (::invalid-params (ex-data e))]
                              (rpc-error id -32602 message)
                              (throw e))))
        (rpc-error id -32601 (str "method not found: " method))))))

;; --- the transport -------------------------------------------------------------------

(def ^:private max-body-bytes "axum's default body limit, which skilj's endpoint has." (* 2 1024 1024))

(defn- header [headers name]
  (some (fn [[k v]] (when (.equalsIgnoreCase ^String name ^String k) v)) headers))

(defn- json-response [status body & [headers]]
  {:status status :headers (assoc headers "content-type" "application/json") :body (json/write-str body)})

(defn- authenticate
  "The caller the request's bearer credential names - `{:role ..}` or
  `{:token ..}` - or `{:presented? ..}`: whether what it presented at least
  had the shape of a credential. Throws only for what isn't the caller's
  fault."
  [engine headers]
  (let [value (header headers "authorization")
        credential (when (and value (str/starts-with? value "Bearer ")) (subs value 7))
        parts (some-> credential (str/split #"\." -1))
        rejected {:presented? true}]
    (if (or (nil? parts) (some empty? parts) (not (#{2 3} (count parts))))
      {:presented? false}
      (if (= 2 (count parts))
        (let [token (tokens/authenticate (:ds engine) credential)]
          (if (and (= :command (:kind token)) (= :active (:status token)))
            {:token (assoc token :credential credential)}
            rejected))
        (if-let [idp (:identity-provider engine)]
          (try {:role (access/role-for-jwt (:ds engine)
                                           ;; Tokens issued for this resource (RFC 8707); GraphQL
                                           ;; keeps its own audiences.
                                           (if-let [url (get-in engine [:agent-endpoint :url])]
                                             (assoc idp :audiences [url])
                                             idp)
                                           credential)}
               (catch clojure.lang.ExceptionInfo e
                 (if (:skilj/error (ex-data e)) rejected (throw e))))
          rejected)))))

(defn- metadata-url
  "The metadata's public URL: the resource's origin, the well-known prefix
  and the resource's path, a proxy's prefix included."
  [url]
  (let [[_ origin resource-path] (re-matches #"([^:]+://[^/]+)(.*)" url)]
    (str origin "/.well-known/oauth-protected-resource" resource-path)))

(defn- unauthenticated [{{:keys [url]} :agent-endpoint} presented?]
  (json-response 401 {"error" "a valid bearer credential is required: a JWT or a CommandToken"}
                 {"www-authenticate" (cond-> "Bearer"
                                       url (str " resource_metadata=\"" (metadata-url url) "\"")
                                       (and url presented?) (str ", error=\"invalid_token\""))}))

(defn- post [engine {:keys [headers] :as request}]
  (if-let [text (body/read-body request max-body-bytes)]
    (if (header headers "origin")
      ;; What could be DNS rebinding: agents send no Origin, browsers do.
      (json-response 403 {"error" "requests with an Origin header are refused: browser clients aren't supported"})
      (let [caller (authenticate engine headers)
            protocol-version (header headers "mcp-protocol-version")]
        (cond
          (contains? caller :presented?) (unauthenticated engine (:presented? caller))

          (and protocol-version (not (some #{protocol-version} protocol-versions)))
          (json-response 400 {"error" (str "unsupported MCP-Protocol-Version; supported: "
                                           (str/join ", " protocol-versions))})
          :else
          (let [[message problem] (try [(body/read-json text)]
                                       (catch clojure.lang.ExceptionInfo e
                                         [nil (or (::body/syntax (ex-data e)) (throw e))]))]
            (cond
              problem (json-response 400 (rpc-error nil -32700 (str "parse error: " problem)))
              (not (map? message))
              (json-response 400 (rpc-error nil -32600 (str "invalid request: a message is a JSON object (batches"
                                                            " aren't supported)")))
              :else (if-let [response (answer engine caller message)]
                      (json-response 200 response)
                      {:status 202 :headers {} :body ""}))))))
    {:status 413 :headers {"content-type" "text/plain; charset=utf-8"}
     :body "Failed to buffer the request body: length limit exceeded"}))

(defn- metadata [{:keys [agent-endpoint identity-provider]}]
  (json-response 200 {"resource" (:url agent-endpoint)
                      "authorization_servers" [(:issuer identity-provider)]
                      "bearer_methods_supported" ["header"]}
                 {"cache-control" "max-age=3600"}))

(defn serves?
  "Whether the endpoint, when `engine` has it, answers `request-path`."
  [{:keys [agent-endpoint]} request-path]
  (boolean (and agent-endpoint
                (or (= path request-path) (and (:url agent-endpoint) (= metadata-path request-path))))))

(defn handle
  "Answers a request `serves?` says is the endpoint's (see
  `skilj.rest/handler` for the maps)."
  [engine {:keys [method] :as request}]
  (let [method (str/upper-case (or method ""))]
    (try
      (if (= metadata-path (:path request))
        (case method
          "GET" (metadata engine)
          "HEAD" (assoc (metadata engine) :body "")
          {:status 405 :headers {"allow" "GET,HEAD"} :body ""})
        (case method
          "POST" (post engine request)
          ("GET" "DELETE") (json-response 405 {"error" "this endpoint answers POST only: no SSE stream, no sessions"}
                                          {"allow" "POST"})
          "HEAD" {:status 405 :headers {"allow" "POST" "content-type" "application/json"} :body ""}
          {:status 405 :headers {"allow" "POST,GET,HEAD,DELETE"} :body ""}))
      (catch Exception e
        (log/error e "skilj: the agent endpoint failed to answer a request")
        (json-response 500 {"error" "internal error"}))
      (finally
        (body/close-stream! request)))))
