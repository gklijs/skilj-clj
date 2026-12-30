(ns skilj.vault
  "skilj's `VaultTransitProvider` (docs/architecture.md §230): the master key
  in HashiCorp Vault's or OpenBao's Transit secrets engine. The key never
  leaves Vault: skilj sends a data key to be encrypted and gets the
  ciphertext back, sends the ciphertext to get the data key back, and a
  rotation's rewrap happens inside Vault without the data key ever coming
  out. Retiring raises the key's `min_decryption_version`, so Vault itself
  refuses the old versions. What it stores is what skilj stores - the
  ciphertext `vault:v<n>:...` as bytes, named `vault-transit:<mount>/<key>` -
  so either runtime reads the data keys the other wrapped.

  Setting it up:

      vault secrets enable transit
      vault write -f transit/keys/skilj

  and a token whose policy allows `update` on `transit/encrypt/skilj`,
  `transit/decrypt/skilj` and `transit/rewrap/skilj`, `read` on
  `transit/keys/skilj`, and - for rotating from skilj - `update` on
  `transit/keys/skilj/rotate` and `transit/keys/skilj/config`. Bounded
  contexts given keys of their own need the same on each of those keys - a
  path glob like `transit/+/skilj-*` - plus `create` and `delete` on
  `transit/keys/<key>` when skilj creates and deletes them."
  (:require [clojure.string :as str]
            [skilj.encryption :as enc]
            [skilj.json :as json])
  (:import (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
           (java.nio.charset StandardCharsets)
           (java.time Duration)
           (java.util Base64)))

(def ^:private timeout (Duration/ofSeconds 10))

(defn- default-client ^HttpClient []
  (-> (HttpClient/newBuilder) (.connectTimeout timeout) (.build)))

(defn- fail [error msg & [data]]
  (throw (ex-info msg (assoc data :skilj/error error))))

(defn- unavailable [name message]
  (fail :encryption-key-provider-unavailable (str "key provider " name " is unavailable: " message)
        {:provider name :message message}))

(defn- refused [name message & [data]]
  (fail :encryption-key-provider-refused (str "key provider " name " refused: " message)
        (merge {:provider name :message message} data)))

(def ^:private reasons
  {200 "OK" 204 "No Content" 400 "Bad Request" 403 "Forbidden" 404 "Not Found" 405 "Method Not Allowed"
   429 "Too Many Requests" 500 "Internal Server Error" 502 "Bad Gateway" 503 "Service Unavailable"})

(defn- status-text
  "An HTTP status as reqwest's `StatusCode` displays it, `400 Bad Request`."
  [status]
  (str/trim (str status " " (get reasons status ""))))

(defn- errors-of
  "A parsed body's `errors`, or the body, as JSON."
  [body]
  (json/write-str (if (and (map? body) (contains? body "errors")) (get body "errors") body)))

(defn- errors
  "Vault's `errors` array, or the body as it came."
  [text]
  (let [parsed (try (json/read-str text) (catch Exception _ ::not-json))]
    (if (and (map? parsed) (contains? parsed "errors"))
      (json/write-str (get parsed "errors"))
      (str/trim text))))

(defn- token [{:keys [name token token-file]}]
  (if token-file
    (try (str/trim (slurp token-file :encoding "UTF-8"))
         (catch Exception e (unavailable name (str "reading " token-file ": " (.getMessage e)))))
    token))

(defn- send!
  "One request to `/v1/<mount>/<path>`: `[status text]`, or throws
  unavailable for no answer, a 5xx or a 429."
  [{:keys [name address mount namespace ^HttpClient client] :as p} method path body]
  (let [request (cond-> (HttpRequest/newBuilder (URI/create (str address "/v1/" mount "/" path)))
                  true (.timeout timeout)
                  true (.header "X-Vault-Token" (str (token p)))
                  namespace (.header "X-Vault-Namespace" namespace)
                  body (.header "Content-Type" "application/json")
                  true (.method method (if body
                                         (HttpRequest$BodyPublishers/ofString (json/write-str body) StandardCharsets/UTF_8)
                                         (HttpRequest$BodyPublishers/noBody))))
        ^java.net.http.HttpResponse response (try (.send client (.build ^java.net.http.HttpRequest$Builder request)
                             (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))
                      (catch InterruptedException e (throw e))
                      (catch Exception e
                        (unavailable name (str path ": " (or (.getMessage e) (.getName (class e)))))))
        status (.statusCode response)
        text (str (.body response))]
    (when (or (>= status 500) (= 429 status))
      (unavailable name (str path ": " (status-text status) " " (errors text))))
    [status text]))

(defn- request-with-body
  "One request answering its HTTP status and parsed body whatever the
  status, except a 5xx, a 429 or no answer, which are unavailable: for a
  caller that reads a refusal's body, as `rewrap` does a batch's."
  [p method path body]
  (let [[status text] (send! p method path body)]
    [status (when-not (str/blank? text)
              (try (json/read-str text)
                   (catch Exception e
                     (refused (:name p) (str path ": " (status-text status) ", not JSON: " (.getMessage e))))))]))

(defn- request
  "One request answering the response's `data`. A refusal keeps its HTTP
  status in its ex-data (`:status`), so a caller can tell \"the key refused
  this\" from \"Vault refused the request\"."
  [p method path body]
  (let [[status text] (send! p method path body)]
    (when-not (<= 200 status 299)
      (refused (:name p) (str path ": " (status-text status) " " (errors text)) {:status status}))
    (when-not (str/blank? text)
      (get (try (json/read-str text)
                (catch Exception e (refused (:name p) (str path ": not JSON: " (.getMessage e)))))
           "data"))))

(defn- call
  "A Transit call: `body` posted, or a GET without one."
  [p path body]
  (request p (if body "POST" "GET") path body))

(defn- version-of
  "The version in a Transit ciphertext, `vault:v<n>:...`."
  [^String ciphertext]
  (when-let [[_ n] (re-find #"^vault:v([0-9]+)(?::|$)" ciphertext)]
    (try (let [v (Long/parseLong n)] (when (<= v 4294967295) v))
         (catch NumberFormatException _ nil))))

(defn- wrapped-from [p ^String ciphertext]
  {:version (or (version-of ciphertext)
                (refused (:name p) (str "unexpected ciphertext " (subs ciphertext 0 (min 12 (count ciphertext))) "...")))
   :ciphertext (.getBytes ciphertext StandardCharsets/UTF_8)})

(defn- ciphertext-text ^String [^bytes ciphertext]
  (String. ciphertext StandardCharsets/UTF_8))

(defn- str-field [m field]
  (let [v (when (map? m) (get m field))] (when (string? v) v)))

(defn- item-error
  "A per-item `error`, unless empty."
  [result]
  (let [e (str-field result "error")] (when-not (str/blank? e) e)))

(defn- retired? [^String error]
  (or (str/includes? error "too old") (str/includes? error "disallowed by policy")))

(defn- decrypt-failed []
  (ex-info "AEAD decryption failed - corrupted or tampered ciphertext, or the wrong key"
           {:skilj/error :encryption-decrypt-failed}))

(defn- version-retired [version]
  (ex-info (str "the master key version " version " this data key is wrapped under is retired")
           {:skilj/error :encryption-key-version-retired :version version}))

(defn- refusal [error {:keys [version]}]
  (if (retired? error) (version-retired version) (decrypt-failed)))

(defn- unwrap-batch
  "Transit's batch `decrypt`: one request for the batch, and for a single
  unwrap too. One result per input, in order: the 32-byte data key, or an
  `ExceptionInfo` for the key refusing that ciphertext. Transit's answers
  are told apart (docs/architecture.md §230, §250):

  - per-item results, from a 200 or a 400, are read item by item: a failed
    item is this key refusing that ciphertext - wrong key material or a
    corrupt ciphertext - `encryption_decrypt_failed`, or
    `encryption_key_version_retired` for a version below
    `min_decryption_version`;
  - a 400 without them saying `encryption key not found` is a key this
    Vault doesn't have, refusing every item the same way;
  - any other 400, and a 404 (a mount that isn't there), is Vault refusing
    the request, no verdict on the data keys: it throws
    `encryption_key_provider_refused`, so nothing is marked unreadable on a
    guess, and so does a 403, the token's permissions;
  - 5xx, 429 and no answer throw `encryption_key_provider_unavailable`."
  [{:keys [key name] :as p} wrapped]
  (if (empty? wrapped)
    []
    (let [path (str "decrypt/" key)
          [status body] (request-with-body p "POST" path
                                           {"batch_input" (mapv (fn [w] {"ciphertext" (ciphertext-text (:ciphertext w))}) wrapped)
                                            "partial_failure_response_code" 200})
          _ (when-not (#{200 400} status) (refused name (str path ": " (status-text status) " " (errors-of body))))
          results (let [r (get-in body ["data" "batch_results"])] (when (sequential? r) r))]
      (cond
        (and (nil? results) (= 400 status) (str/includes? (errors-of body) "encryption key not found"))
        (mapv (fn [_] (decrypt-failed)) wrapped)

        (nil? results) (refused name (str path ": " (status-text status) " " (errors-of body)))

        (not= (count results) (count wrapped)) (refused name "decrypt answered no batch of the right size")

        :else
        (mapv (fn [result input]
                (let [error (item-error result)
                      plaintext (str-field result "plaintext")]
                  (cond
                    error (refusal error input)
                    plaintext (let [bytes (try (.decode (Base64/getDecoder) ^String plaintext)
                                               (catch IllegalArgumentException _ nil))]
                                (if (and bytes (= 32 (alength ^bytes bytes))) bytes (decrypt-failed)))
                    :else (decrypt-failed))))
              results wrapped)))))

(defn- wrap-batch
  "Transit's batch `encrypt`: one request for the batch. An item Vault
  answers without a ciphertext fails the batch."
  [{:keys [key name] :as p} data-keys]
  (if (empty? data-keys)
    []
    (let [data (call p (str "encrypt/" key)
                     {"batch_input" (mapv (fn [^bytes k] {"plaintext" (.encodeToString (Base64/getEncoder) k)}) data-keys)})
          results (get data "batch_results")]
      (when-not (and (sequential? results) (= (count results) (count data-keys)))
        (refused name "encrypt answered no batch of the right size"))
      (mapv (fn [result]
              (wrapped-from p (or (str-field result "ciphertext")
                                  (refused name (str "encrypt answered no ciphertext for an item: "
                                                     (or (str-field result "error") "no error given"))))))
            results))))

(defn- rewrap
  "Transit's batch `rewrap`, the data keys never leaving Vault. Vault answers
  a batch in which an item failed with HTTP 400 - unless
  `partial_failure_response_code` (Vault 1.14+, OpenBao) is set and some
  item succeeded - so a 400 still carries `batch_results`, read item by
  item: one bad ciphertext must not fail the batch, or a context's rewrap
  would stall on it forever. One result per input: the new wrap, or an
  `ExceptionInfo` for the key refusing that ciphertext."
  [{:keys [key name] :as p} wrapped]
  (if (empty? wrapped)
    []
    (let [path (str "rewrap/" key)
          [status body] (request-with-body p "POST" path
                                           {"batch_input" (mapv (fn [w] {"ciphertext" (ciphertext-text (:ciphertext w))}) wrapped)
                                            "partial_failure_response_code" 200})
          _ (when-not (#{200 400} status) (refused name (str path ": " (status-text status) " " (errors-of body))))
          results (get-in body ["data" "batch_results"])]
      (when-not (and (sequential? results) (= (count results) (count wrapped)))
        (refused name "rewrap answered no batch of the right size"))
      (mapv (fn [result input]
              (let [error (item-error result)
                    ciphertext (str-field result "ciphertext")]
                (cond
                  (and ciphertext (nil? error)) (wrapped-from p ciphertext)
                  (and error (retired? error)) (version-retired (:version input))
                  :else (decrypt-failed))))
            results wrapped))))

(defn- versions [{:keys [key name] :as p}]
  (let [data (call p (str "keys/" key) nil)
        number (fn [field]
                 (let [n (get data field)]
                   (if (and (integer? n) (<= 0 n 4294967295))
                     (long n)
                     (refused name (str "the key has no " field)))))]
    {:latest (number "latest_version") :min-decryption (number "min_decryption_version")}))

(defn- single
  "The one result of a batch of one, thrown when it is a refusal."
  [name results]
  (when-not (= 1 (count results))
    (refused name (str "a batch of one answered " (count results) " results")))
  (let [r (first results)]
    (if (instance? Throwable r) (throw r) r)))

(defn- provider
  "The provider map over the connection settings `p`."
  [p]
  (let [{:keys [name key]} p]
    {:name name
     :wrap (fn [data-key] (single name (wrap-batch p [data-key])))
     :unwrap (fn [wrapped] (single name (unwrap-batch p [wrapped])))
     :wrap-batch (fn [data-keys] (wrap-batch p data-keys))
     :unwrap-batch (fn [wrapped] (unwrap-batch p wrapped))
     :rewrap (fn [wrapped] (rewrap p wrapped))
     :versions (fn [] (versions p))
     :rotate (fn [] (call p (str "keys/" key "/rotate") {}) (:latest (versions p)))
     :retire-below (fn [version] (call p (str "keys/" key "/config") {"min_decryption_version" version}) nil)
     ;; The Transit key `k` on the same mount, with the same token.
     :key (fn [k]
            (enc/valid-key-name! k)
            (provider (assoc p :key k :name (str "vault-transit:" (:mount p) "/" k))))
     ;; `vault write -f transit/keys/<key>` - an AES-256-GCM key - unless
     ;; reading the key finds it there already: Vault answers a write to an
     ;; existing key with success too, so only the read tells whether this
     ;; created it. Only a 404 says the key isn't there: a 403 - a token that
     ;; may create but not read - must not be taken for it, or an existing
     ;; key would be claimed as created.
     :create (fn []
               (if (try (request p "GET" (str "keys/" key) nil) false
                        (catch clojure.lang.ExceptionInfo e
                          (if (= 404 (:status (ex-data e))) true (throw e))))
                 (do (call p (str "keys/" key) {"type" "aes256-gcm96"}) true)
                 false))
     ;; Allows deletion on the key, then deletes it.
     :delete (fn []
               (call p (str "keys/" key "/config") {"deletion_allowed" true})
               (request p "DELETE" (str "keys/" key) nil)
               nil)}))

(defn- valid-mount!
  "Validates a Vault Transit mount path after trimming leading and trailing `/`
  characters. Requires one or more `/`-separated segments, each 1 to 64 ASCII
  characters matching `[A-Za-z0-9_.-]+` and neither `.` nor `..`."
  [mount]
  (when-not (string? mount)
    (refused "vault-transit" (str "mount path " (pr-str mount) " must be a string")))
  (let [trimmed (str/replace mount #"^/+|/+$" "")
        segments (str/split trimmed #"/" -1)]
    (when (or (str/blank? trimmed)
              (some #(not (and (<= 1 (count %) 64)
                               (not (#{"." ".."} %))
                               (re-matches #"[A-Za-z0-9_.-]+" %)))
                    segments))
      (refused "vault-transit"
               (str "mount path " (pr-str mount)
                    " must contain one or more '/'-separated segments of 1 to 64 ASCII"
                    " letters, digits, '_', '.' or '-', excluding '.' and '..'")))
    trimmed))

(defn vault-transit-provider
  "skilj's `VaultTransitProvider`: the Transit key `key` at `address`
  (`https://vault.example:8200`), authenticating with `token`. Its name is
  `vault-transit:<mount>/<key>`; a bounded context's own key `k` is the
  Transit key `k` on the same mount.

  Validates `key` with `skilj.encryption/valid-key-name!` (1 to 64 ASCII
  letters, digits, `-` or `_`) and validates `:mount` (after trimming leading
  and trailing `/`) as one or more `/`-separated segments of 1 to 64 ASCII
  characters matching `[A-Za-z0-9_.-]+`, excluding `.` and `..`. Invalid keys
  or mounts throw `:encryption-key-provider-refused`.

  Options:

  - `:mount`: the Transit engine's mount path, `transit` by default;
  - `:token-file`: a file a Vault Agent keeps a fresh token in, read again
    for every request, instead of `token` (which may then be nil);
  - `:namespace`: the Vault Enterprise / OpenBao namespace;
  - `:http-client`: a `java.net.http.HttpClient` of your own, for TLS
    settings (a private CA, say).

  Each request times out after 10 seconds."
  [address key token & {:keys [mount token-file namespace http-client]}]
  (enc/valid-key-name! key)
  (let [mount (valid-mount! (if (nil? mount) "transit" mount))]
    (provider {:address (str/replace address #"/+$" "")
               :mount mount
               :key key
               :token token
               :token-file token-file
               :namespace namespace
               :client (or http-client (default-client))
               :name (str "vault-transit:" mount "/" key)})))

(defn vault-transit-provider-from-env
  "`vault-transit-provider` for `key`, with the address, token and namespace
  from `VAULT_ADDR`, `VAULT_TOKEN` (or `VAULT_TOKEN_FILE`, a file a Vault
  Agent keeps a token in) and `VAULT_NAMESPACE`, as Vault's own CLI reads
  them. `opts` as `vault-transit-provider` takes them, over those."
  [key & {:as opts}]
  (let [missing #(fail :encryption-key-provider-refused (str "key provider vault-transit refused: " % " is not set")
                       {:provider "vault-transit" :message (str % " is not set")})
        address (or (System/getenv "VAULT_ADDR") (missing "VAULT_ADDR"))
        token-file (System/getenv "VAULT_TOKEN_FILE")
        token (when-not token-file
                (or (System/getenv "VAULT_TOKEN") (missing "VAULT_TOKEN or VAULT_TOKEN_FILE")))]
    (vault-transit-provider address key token
                            (merge (cond-> {}
                                     token-file (assoc :token-file token-file)
                                     (System/getenv "VAULT_NAMESPACE") (assoc :namespace (System/getenv "VAULT_NAMESPACE")))
                                   opts))))
