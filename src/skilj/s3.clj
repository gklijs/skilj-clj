(ns skilj.s3
  "skilj-blob-s3's `S3BlobStore` (docs/architecture.md §239): a
  `skilj.blobs/BlobStore` on S3 or anything S3-compatible, so large
  payloads' bytes live outside Postgres. Hand it to `skilj.core/start!` as
  `:blob-store`.

  The store only ever sees opaque bytes: a blob with a subject reaches it as
  sealed frames, so the bucket holds no plaintext of it and `forgetSubject`
  leaves nothing readable there even before the collection pass removes the
  object. A blob without a subject is stored as it came, so give the bucket
  the access control and encryption at rest such bytes need.

  An upload goes up in parts of 10 MiB as it is read rather than being held
  in memory, so `:max-blob-bytes` can go past the Postgres store's limit. A
  failed or too-large upload is aborted and leaves nothing behind. Objects
  are named `<prefix>/<bounded context>/<blob id>`, and keyed, addressed and
  signed as skilj's (object_store's) are, so skilj and skilj-clj instances
  share a bucket as they share a database.

  Requests are signed with AWS Signature Version 4, on `java.net.http`. The
  credentials are static ones (`:access-key-id`, `:secret-access-key`,
  `:session-token`) or a `:credentials` function, called for every request,
  that answers them. The latter is how to use credentials this namespace
  doesn't fetch itself - an instance profile, a web identity, ECS - for
  instance through the AWS SDK:

      (let [chain (software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider/create)]
        (s3-blob-store {:bucket \"skilj\" :prefix \"blobs\"
                        :credentials #(let [c (.resolveCredentials chain)]
                                        {:access-key-id (.accessKeyId c)
                                         :secret-access-key (.secretAccessKey c)
                                         :session-token (when (instance? software.amazon.awssdk.auth.credentials.AwsSessionCredentials c)
                                                          (.sessionToken c))})}))"
  (:require [clojure.string :as str]
            [skilj.blobs :as blobs])
  (:import (java.io ByteArrayOutputStream IOException InputStream PushbackInputStream)
           (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse HttpResponse$BodyHandlers)
           (java.nio.charset StandardCharsets)
           (java.security MessageDigest)
           (java.time Duration Instant ZoneOffset)
           (java.time.format DateTimeFormatter)
           (javax.crypto Mac)
           (javax.crypto.spec SecretKeySpec)))

(defn- fail [msg]
  (throw (ex-info msg {:skilj/error :blob-store-error "0" msg})))

;; --- object keys and URLs, as object_store forms them ----------------------------------

(defn- percent [^long b] (format "%%%02X" (bit-and b 0xff)))

(def ^:private avoided
  "The bytes object_store's `PathPart` encodes besides controls and non-ASCII:
  the delimiter and what AWS and Google Cloud Storage advise against."
  (set (map int "/\\{^}%`]\">[~<#|\r\n*?")))

(defn- path-part [^String s]
  (case s
    "." "%2E"
    ".." "%2E%2E"
    (let [sb (StringBuilder.)]
      (doseq [b (.getBytes s StandardCharsets/UTF_8)
              :let [u (bit-and (long b) 0xff)]]
        (if (or (< u 0x20) (>= u 0x7f) (avoided u))
          (.append sb ^String (percent u))
          (.append sb (char u))))
      (str sb))))

(defn object-key
  "The S3 object key of `storage-key`, as object_store's `Path::from` makes
  it: split on `/`, empty parts dropped, each part percent-encoded."
  [^String storage-key]
  (str/join "/" (map path-part (remove empty? (str/split storage-key #"/")))))

(defn- unreserved? [^long u]
  (or (<= (int \A) u (int \Z)) (<= (int \a) u (int \z)) (<= (int \0) u (int \9))
      (= u (int \-)) (= u (int \.)) (= u (int \_)) (= u (int \~))))

(defn uri-encode
  "RFC 3986 percent-encoding of everything but the unreserved characters (and
  `/` when `keep-slash?`), as SigV4 and object_store's `STRICT_ENCODE_SET`
  do it."
  ([s] (uri-encode s false))
  ([^String s keep-slash?]
   (let [sb (StringBuilder.)]
     (doseq [b (.getBytes s StandardCharsets/UTF_8)
             :let [u (bit-and (long b) 0xff)]]
       (if (or (unreserved? u) (and keep-slash? (= u (int \/))))
         (.append sb (char u))
         (.append sb ^String (percent u))))
     (str sb))))

;; --- Signature Version 4 ---------------------------------------------------------------

(def empty-sha256 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

(defn- hex [^bytes b] (apply str (map #(format "%02x" (bit-and % 0xff)) b)))

(defn- sha256-hex [^bytes b] (hex (.digest (MessageDigest/getInstance "SHA-256") b)))

(defn- hmac ^bytes [^bytes key ^String data]
  (let [mac (Mac/getInstance "HmacSHA256")]
    (.init mac (SecretKeySpec. key "HmacSHA256"))
    (.doFinal mac (.getBytes data StandardCharsets/UTF_8))))

(def ^:private ^DateTimeFormatter amz-date (.withZone (DateTimeFormatter/ofPattern "yyyyMMdd'T'HHmmss'Z'") ZoneOffset/UTC))

(defn- host-of
  "The `Host` header java.net.http sends for `uri`: the port only when the
  URI names one."
  [^URI uri]
  (if (neg? (.getPort uri)) (.getHost uri) (str (.getHost uri) ":" (.getPort uri))))

(defn canonical-query
  "`query`, pairs of strings, as SigV4 canonicalises it: each name and value
  encoded, sorted by name and then value."
  [query]
  (str/join "&" (sort (map (fn [[k v]] (str (uri-encode k) "=" (uri-encode (or v "")))) query))))

(defn sign
  "The headers that sign a request with SigV4, `{\"authorization\" ..
  \"x-amz-date\" .. \"x-amz-content-sha256\" .. [\"x-amz-security-token\" ..]}`.
  `request`: `:method`, `:uri` (a java.net.URI, its path already encoded,
  without a query), `:query` (pairs, unencoded), `:headers` (lowercase names
  to sign besides host and the `x-amz-` ones), `:payload-sha256`. `opts`:
  `:region`, `:service`, `:credentials` and `:now`."
  [{:keys [method ^URI uri query headers payload-sha256]}
   {:keys [region service credentials ^Instant now]}]
  (let [{:keys [access-key-id secret-access-key session-token]} credentials
        date (.format amz-date now)
        day (subs date 0 8)
        amz (cond-> {"x-amz-date" date "x-amz-content-sha256" payload-sha256}
              session-token (assoc "x-amz-security-token" session-token))
        signed (into (sorted-map) (merge {"host" (host-of uri)} headers amz))
        names (str/join ";" (keys signed))
        path (let [p (.getRawPath uri)] (if (str/blank? p) "/" p))
        canonical (str/join "\n" [method path (canonical-query query)
                                  (apply str (map (fn [[k v]] (str k ":" (str/trim (str v)) "\n")) signed))
                                  names payload-sha256])
        scope (str day "/" region "/" service "/aws4_request")
        to-sign (str/join "\n" ["AWS4-HMAC-SHA256" date scope (sha256-hex (.getBytes ^String canonical StandardCharsets/UTF_8))])
        key (reduce hmac (.getBytes (str "AWS4" secret-access-key) StandardCharsets/UTF_8)
                    [day region service "aws4_request"])]
    (assoc amz "authorization"
           (str "AWS4-HMAC-SHA256 Credential=" access-key-id "/" scope
                ", SignedHeaders=" names ", Signature=" (hex (hmac key to-sign))))))

;; --- requests ----------------------------------------------------------------------------

(def ^:private timeout (Duration/ofSeconds 30))

(def part-bytes "The size of an upload's parts, object_store's `BufWriter` capacity." (* 10 1024 1024))

(def ^:private retry
  "object_store's default retry: up to 10 retries within 3 minutes, backing
  off from 100 ms, doubling, to at most 15 s."
  {:max-retries 10 :timeout-ms (* 3 60 1000) :initial-ms 100 :max-ms 15000})

(defn- retryable? [status] (or (>= status 500) (= status 429) (= status 408)))

(defn- xml-text
  "The text of the first `<tag>` in `body`, entities unescaped."
  [^String body tag]
  (when-let [[_ v] (and body (re-find (re-pattern (str "<" tag ">([^<]*)</" tag ">")) body))]
    (-> v (str/replace "&quot;" "\"") (str/replace "&apos;" "'") (str/replace "&lt;" "<")
        (str/replace "&gt;" ">") (str/replace "&amp;" "&"))))

(defn- error-text [method key status ^String body]
  (let [code (xml-text body "Code") message (xml-text body "Message")]
    (str "S3 " method " " key " failed: " status
         (cond (and code message) (str " " code ": " message)
               code (str " " code)
               (not (str/blank? body)) (str " " (str/trim body))))))

(defn- credentials-of [{:keys [credentials]}]
  (let [c (credentials)]
    (when-not (and (:access-key-id c) (:secret-access-key c))
      (fail "S3 credentials are missing an access key id or a secret access key"))
    c))

(defn- send-once
  ^HttpResponse [{:keys [^HttpClient client region] :as store} method ^URI uri query ^bytes body handler]
  (let [query-text (canonical-query query)
        full (if (seq query) (URI/create (str uri "?" query-text)) uri)
        headers (sign {:method method :uri uri :query query
                       :payload-sha256 (if body (sha256-hex body) empty-sha256)}
                      {:region region :service "s3" :credentials (credentials-of store) :now (Instant/now)})
        builder (reduce (fn [^java.net.http.HttpRequest$Builder b [k v]] (.header b k v))
                        (-> (HttpRequest/newBuilder full) (.timeout timeout))
                        headers)]
    (.send client
           (.build (.method ^java.net.http.HttpRequest$Builder builder method
                            (if body (HttpRequest$BodyPublishers/ofByteArray body) (HttpRequest$BodyPublishers/noBody))))
           handler)))

(defn- request
  "Sends the request, retrying as object_store does: `{:status :headers
  :body}`, the body a string, or an InputStream with `:stream? true`. A
  status outside `ok` is a `:blob-store-error`."
  [store method key query body & {:keys [stream? ok] :or {ok #{200}}}]
  (let [uri (URI/create (str (:bucket-endpoint store) "/" (uri-encode key true)))
        handler (if stream? (HttpResponse$BodyHandlers/ofInputStream) (HttpResponse$BodyHandlers/ofString))
        started (System/currentTimeMillis)
        {:keys [max-retries timeout-ms initial-ms max-ms]} (:retry store retry)]
    (loop [attempt 0]
      (let [result (try (send-once store method uri query body handler)
                        (catch IOException e e))
            status (when (instance? HttpResponse result) (.statusCode ^HttpResponse result))
            again? (and (< attempt max-retries)
                        (< (- (System/currentTimeMillis) started) timeout-ms)
                        (or (instance? IOException result) (retryable? status)))]
        (if again?
          (do (when (and stream? status) (.close ^InputStream (.body ^HttpResponse result)))
              (Thread/sleep (long (* (min max-ms (* initial-ms (Math/pow 2 attempt))) (+ 0.5 (rand 0.5)))))
              (recur (inc attempt)))
          (cond
            (instance? IOException result)
            (fail (str "S3 " method " " key " failed: " (.getMessage ^IOException result)))
            (ok status)
            {:status status :headers (.headers ^HttpResponse result) :body (.body ^HttpResponse result)}
            :else
            (let [text (if stream?
                         (with-open [^InputStream in (.body ^HttpResponse result)]
                           (String. (.readAllBytes in) StandardCharsets/UTF_8))
                         (.body ^HttpResponse result))]
              (fail (error-text method key status text)))))))))

(defn- header [{:keys [^java.net.http.HttpHeaders headers]} name]
  (.orElse (.firstValue headers name) nil))

;; --- uploads ---------------------------------------------------------------------------------

(defn- read-part
  "Up to `part-bytes` of `in`, taken in by `update` (which refuses past the
  limit): `[bytes ended?]`, peeking one byte past a full part to know whether
  more follows."
  [^PushbackInputStream in update]
  (let [out (ByteArrayOutputStream.)
        buf (byte-array 65536)]
    (loop []
      (let [room (- part-bytes (.size out))]
        (if (zero? room)
          (let [b (.read in)]
            (if (neg? b) [(.toByteArray out) true] (do (.unread in b) [(.toByteArray out) false])))
          (let [n (.read in buf 0 (int (min room (alength buf))))]
            (if (neg? n)
              [(.toByteArray out) true]
              (do (update buf n) (.write out buf 0 n) (recur)))))))))

(defn- counter
  "A function taking in `(buf n)`, refusing once the total passes
  `max-bytes`, as skilj's `HashingCounter`; `@state` holds `[size digest]`."
  [max-bytes]
  (let [digest (MessageDigest/getInstance "SHA-256")
        size (volatile! 0)]
    {:update (fn [^bytes buf n]
               (vswap! size + n)
               (when (> @size max-bytes)
                 (throw (ex-info (str "this blob is larger than the " max-bytes " bytes a blob may hold")
                                 {:skilj/error :blob-too-large :limit max-bytes})))
               (.update digest buf 0 (int n)))
     :finish (fn [] [@size (hex (.digest digest))])}))

(defn- complete-body [etags]
  (str "<CompleteMultipartUpload>"
       (apply str (map-indexed (fn [i etag]
                                 (str "<Part><PartNumber>" (inc i) "</PartNumber><ETag>"
                                      (-> etag (str/replace "&" "&amp;") (str/replace "\"" "&quot;"))
                                      "</ETag></Part>"))
                               etags))
       "</CompleteMultipartUpload>"))

(defn- put-object! [store key ^InputStream in max-bytes]
  (let [{:keys [update finish]} (counter max-bytes)
        in (PushbackInputStream. in 1)
        next-part #(read-part in update)
        [first-part ended?] (next-part)]
    (if ended?
      (request store "PUT" key nil first-part)
      (let [upload-id (or (xml-text (:body (request store "POST" key [["uploads" ""]] nil)) "UploadId")
                          (fail (str "S3 POST " key " answered no UploadId")))
            upload-part (fn [n ^bytes bytes]
                          (or (header (request store "PUT" key [["partNumber" (str n)] ["uploadId" upload-id]] bytes) "etag")
                              (fail (str "S3 PUT " key " part " n " answered no ETag"))))]
        (try
          (let [etags (loop [etags [(upload-part 1 first-part)]]
                        (let [[bytes ended?] (next-part)
                              etags (conj etags (upload-part (inc (count etags)) bytes))]
                          (if ended? etags (recur etags))))
                body (:body (request store "POST" key [["uploadId" upload-id]]
                                     (.getBytes ^String (complete-body etags) StandardCharsets/UTF_8)))]
            ;; S3 can answer 200 and still report the completion failed.
            (when (and body (str/includes? body "<Error>"))
              (fail (error-text "POST" key 200 body))))
          (catch Throwable e
            ;; Nothing an aborted multipart upload could leave is worth
            ;; masking the reason it stopped.
            (try (request store "DELETE" key [["uploadId" upload-id]] nil :ok #{200 204 404})
                 (catch Exception _))
            (throw e)))))
    (finish)))

;; --- the store -----------------------------------------------------------------------------

(defn- storage-key [{:keys [prefix]} context id]
  (if (str/blank? prefix) (str context "/" id) (str prefix "/" context "/" id)))

(defrecord S3BlobStore [bucket prefix region bucket-endpoint ^HttpClient client credentials]
  blobs/BlobStore
  (put-bytes! [store context id in max-bytes]
    (let [skey (storage-key store context id)
          [size sha256] (put-object! store (object-key skey) in max-bytes)]
      {:storage-key skey :size size :sha256 sha256}))
  (open-bytes [store _context storage-key]
    (:body (request store "GET" (object-key storage-key) nil nil :stream? true)))
  (delete-bytes! [store _context storage-key]
    ;; S3 answers a deletion of something already gone with 204 too.
    (request store "DELETE" (object-key storage-key) nil nil :ok #{200 204 404})
    nil))

(defn- truthy [name v]
  (case (some-> v str/lower-case)
    nil nil
    ("1" "true" "on" "yes" "y") true
    ("0" "false" "off" "no" "n") false
    (fail (str name ": failed to parse " (pr-str v) " as boolean"))))

(defn s3-blob-store
  "A store in `:bucket`, with its objects under `:prefix` (slashes around it
  ignored). `config`:
  - `:region` (default `us-east-1`);
  - `:endpoint`, for an S3-compatible server (`http://localhost:9000`); with
    it requests go to `<endpoint>/<bucket>`, unless
  - `:virtual-hosted-style?`, when the endpoint already names the bucket;
    without an endpoint, `https://<bucket>.s3.<region>.amazonaws.com`, or
    `https://s3.<region>.amazonaws.com/<bucket>` by default;
  - `:allow-http?`, needed for an `http://` endpoint;
  - `:access-key-id`, `:secret-access-key` and `:session-token`, or
    `:credentials`, a function answering a map of them for each request;
  - `:http-client`, a `java.net.http.HttpClient` of your own, for TLS
    settings or a proxy;
  - `:retry`, `{:max-retries :timeout-ms :initial-ms :max-ms}`, object_store's
    default when left out."
  [{:keys [bucket prefix region endpoint virtual-hosted-style? allow-http? access-key-id secret-access-key
           session-token credentials http-client retry]}]
  (when (str/blank? bucket) (fail "an S3 blob store needs a bucket"))
  (let [region (or region "us-east-1")
        endpoint (some-> endpoint (str/replace #"/+$" ""))
        bucket-endpoint (cond (and endpoint virtual-hosted-style?) endpoint
                              endpoint (str endpoint "/" bucket)
                              virtual-hosted-style? (str "https://" bucket ".s3." region ".amazonaws.com")
                              :else (str "https://s3." region ".amazonaws.com/" bucket))
        static {:access-key-id access-key-id :secret-access-key secret-access-key :session-token session-token}]
    (when (and (str/starts-with? (str/lower-case bucket-endpoint) "http://") (not allow-http?))
      (fail (str "the S3 endpoint " bucket-endpoint " is plain HTTP, which needs :allow-http? (AWS_ALLOW_HTTP)")))
    (when-not (or credentials (and access-key-id secret-access-key))
      (fail (str "an S3 blob store needs credentials: an access key id and a secret access key"
                 " (AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY), or a :credentials function")))
    (cond-> (map->S3BlobStore
             {:bucket bucket
              :prefix (str/replace (or prefix "") #"^/+|/+$" "")
              :region region
              :bucket-endpoint bucket-endpoint
              :client (or http-client (-> (HttpClient/newBuilder) (.connectTimeout (Duration/ofSeconds 5)) (.build)))
              :credentials (or credentials (constantly static))})
      retry (assoc :retry retry))))

(defn- env-config
  "object_store's `AmazonS3Builder::from_env`, for what this store reads:
  the `AWS_*` variables, by any of their names."
  [env]
  (let [get-any (fn [& names] (some #(let [v (get env %)] (when-not (str/blank? v) v)) names))]
    {:region (get-any "AWS_REGION" "AWS_DEFAULT_REGION")
     :endpoint (get-any "AWS_ENDPOINT_URL_S3" "AWS_ENDPOINT" "AWS_ENDPOINT_URL")
     :virtual-hosted-style? (truthy "AWS_VIRTUAL_HOSTED_STYLE_REQUEST" (get-any "AWS_VIRTUAL_HOSTED_STYLE_REQUEST"))
     :allow-http? (truthy "AWS_ALLOW_HTTP" (get-any "AWS_ALLOW_HTTP"))
     :access-key-id (get-any "AWS_ACCESS_KEY_ID")
     :secret-access-key (get-any "AWS_SECRET_ACCESS_KEY")
     :session-token (get-any "AWS_SESSION_TOKEN" "AWS_TOKEN")}))

(defn s3-blob-store-from-env
  "A store in `bucket`, with its objects under `prefix`, configured from the
  `AWS_*` environment variables as skilj's `S3BlobStore::from_env`:
  `AWS_REGION` (or `AWS_DEFAULT_REGION`), `AWS_ENDPOINT` (or
  `AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_S3`) and `AWS_ALLOW_HTTP` for an
  S3-compatible server, `AWS_VIRTUAL_HOSTED_STYLE_REQUEST`,
  `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`.
  `config` (as `s3-blob-store` takes it) goes over them."
  ([bucket prefix] (s3-blob-store-from-env bucket prefix {}))
  ([bucket prefix config]
   (s3-blob-store (merge (into {} (remove (comp nil? val)) (env-config (System/getenv)))
                         {:bucket bucket :prefix prefix}
                         config))))
