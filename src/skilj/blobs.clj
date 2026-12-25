(ns skilj.blobs
  "Blob references, the claim check (docs/architecture.md §239), as skilj
  (Rust) has them in the same tables, so either runtime reads and collects
  the blobs the other stored.

  A payload never carries large bytes: it carries a reference,
  `{\"$blob\": id, \"sha256\": .., \"size\": .., \"media_type\": ..}`, and the
  bytes live in a `BlobStore`. Upload first (`upload!`), append second: an
  append whose payload references a blob checks, under the bounded context's
  write lock, that the blob exists in this bounded context, isn't deleted,
  and that its size, hash, media type and subject match the reference
  (`check-claims!`) - and refuses the write otherwise
  (`:blob-reference-invalid`). It then records the reference and marks the
  blob `referenced` (`record-claims!`). A blob still `pending` after its
  grace period, that no parked delivery or pending proposal holds, is an
  orphan, and a collection pass (`collect!`) deletes it.

  A type declares which fields hold references, its blob fields:
  `{:field \"contract\"}`, or `{:field \"scan\" :subject-key \"customer\"
  :subject-field \"customer_id\"}` for bytes encrypted under that subject's
  data key, so forgetting the subject erases them. Stored as skilj stores
  them, `[{\"field\": .., \"subject_key\": .., \"subject_field\": ..}]`.

  Encrypted bytes are stored in frames of 64 KiB of plaintext, each a
  12-byte nonce and AES-256-GCM of the frame, bound to the blob's id, the
  frame's index and whether it is the last - skilj's `seal_blob_frame`."
  (:require [clojure.string :as str]
            [clojure.tools.logging :as log]
            [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.encryption :as enc]
            [skilj.ids :as ids]
            [skilj.json :as json]
            [skilj.query :as q])
  (:import (java.io ByteArrayOutputStream IOException InputStream PushbackInputStream)
           (java.nio ByteBuffer)
           (java.nio.charset StandardCharsets)
           (java.security MessageDigest)
           (java.time Duration Instant OffsetDateTime ZoneOffset)
           (javax.crypto Cipher)
           (javax.crypto.spec GCMParameterSpec SecretKeySpec)))

(def blob-key "The key of a reference's id in a payload." "$blob")

(def default-max-blob-bytes
  "The most bytes one blob may hold by default: 64 MiB, as skilj's
  `DEFAULT_MAX_BLOB_BYTES`."
  (* 64 1024 1024))

(def default-orphan-grace
  "How long an uploaded blob nothing references survives by default: 24
  hours, as skilj's `DEFAULT_ORPHAN_GRACE`."
  (Duration/ofHours 24))

(def collection-batch "Blobs one collection pass handles per bounded context." 500)

(def upload-capability "The capability a Role's grant needs to upload a blob." "blob-upload")

(defn- fail [error msg & [data]]
  (throw (ex-info msg (assoc data :skilj/error error))))

(defn- odt ^OffsetDateTime [^Instant i] (when i (OffsetDateTime/ofInstant i ZoneOffset/UTC)))

;; --- declarations ------------------------------------------------------------------

(defn fields-of
  "A stored type's blob fields (its `blob_fields` JSON, or parsed JSON) as
  `[{:field :subject-key :subject-field}]`."
  [blob-fields]
  (mapv (fn [{:strs [field subject_key subject_field]}]
          {:field field :subject-key subject_key :subject-field subject_field})
        (or (if (string? blob-fields) (json/read-str blob-fields) blob-fields) [])))

(defn ->json
  "Blob fields as skilj stores them (serde leaves an absent subject out)."
  [fields]
  (mapv (fn [{:keys [field subject-key subject-field]}]
          (cond-> {"field" field}
            (some? subject-key) (assoc "subject_key" subject-key)
            (some? subject-field) (assoc "subject_field" subject-field)))
        fields))

(defn subject-encrypted?
  "Whether any blob field is encrypted under a subject's key - skilj's
  `has_subject_encrypted_blob`."
  [fields]
  (boolean (some :subject-key fields)))

(defn subjects
  "The `[subject-key subject-value]` pairs the parsed payload names for the
  subject-encrypted blob fields - skilj's `push_blob_field_subjects`."
  [fields payload]
  (vec (distinct (keep (fn [{:keys [subject-key subject-field]}]
                         (when (and subject-key subject-field)
                           (when-let [v (q/scalar->string (q/field-value payload subject-field))]
                             [subject-key v])))
                       fields))))

;; --- finding references ---------------------------------------------------------------

(defn- may-hold-blob-key?
  "Whether the text could hold a `$blob` key at all: spelled out, or with a
  JSON escape (any `\\u` counts)."
  [^String text]
  (or (str/includes? text "\"$blob\"") (str/includes? text "\\u")))

(defn- float-text [^double d]
  (let [s (.toPlainString (.stripTrailingZeros (BigDecimal. (Double/toString d))))]
    (if (str/includes? s ".") s (str s ".0"))))

(defn- unexpected
  "A JSON value as serde's `Unexpected` shows it."
  [v]
  (cond (string? v) (str "string " (json/write-ordered v))
        (boolean? v) (str "boolean `" v "`")
        (integer? v) (str "integer `" v "`")
        (number? v) (str "floating point `" (float-text (double v)) "`")
        (map? v) "map"
        (sequential? v) "sequence"
        :else "null"))

(def ^:private u64-max (biginteger 18446744073709551615))

(defn- parse-ref
  "The reference a `$blob` object is, or `{:error serde's message}` -
  serde_json reading a `BlobRef` from the object: its fields in key order,
  then the missing ones in the struct's order."
  [m]
  (let [check (fn [k v]
                (case k
                  ("$blob" "sha256" "media_type")
                  (when-not (string? v) (str "invalid type: " (unexpected v) ", expected a string"))
                  "size"
                  (cond (not (integer? v)) (str "invalid type: " (unexpected v) ", expected u64")
                        (or (neg? v) (pos? (compare (biginteger v) u64-max)))
                        (str "invalid value: integer `" v "`, expected u64"))
                  nil))
        error (or (some (fn [[k v]] (check k v)) (json/canonical m))
                  (some #(when-not (contains? m %) (str "missing field `" % "`"))
                        ["$blob" "sha256" "size" "media_type"]))]
    (if error
      {:error error}
      (array-map "$blob" (get m "$blob") "sha256" (get m "sha256") "size" (long (get m "size"))
                 "media_type" (get m "media_type")))))

(defn find-refs
  "Every `$blob` object in the parsed payload, with the dotted path of the
  field holding it - list indices left out, so a list of references is
  declared by the list's own field: `[{:field .. :reference ..}]`, the
  reference `{:error ..}` when it isn't one. In serde_json's key order."
  [payload]
  (let [found (volatile! [])]
    (letfn [(walk [v path]
              (cond
                (and (map? v) (contains? v blob-key))
                (vswap! found conj {:field (str/join "." path) :reference (parse-ref v)})
                (map? v) (doseq [[k x] (json/canonical v)] (walk x (conj path k)))
                (sequential? v) (doseq [x v] (walk x path))))]
      (walk payload []))
    @found))

(defn rendered-refs
  "The well-formed references in a rendered payload's text, as GraphQL's
  `blobs` lists them: `[{:field .. :reference ..}]`."
  [text]
  (if (and (string? text) (may-hold-blob-key? text))
    (->> (find-refs (try (json/read-str text) (catch Exception _ nil)))
         (remove #(:error (:reference %))))
    []))

(defn- refusal [field reason]
  (ex-info (str "the blob reference in " (json/write-ordered field) " is refused: " reason)
           {:skilj/error :blob-reference-invalid :field field :reason reason}))

(defn- declared-ref
  "A found reference checked against the type's blob fields: `{:field
  :reference :subject}`, or the refusal."
  [fields {:keys [field reference]} payload]
  (let [declared (some #(when (= field (:field %)) %) fields)]
    (cond
      (nil? declared) {:refusal (refusal field "this field is not declared as a blob field")}
      (:error reference) {:refusal (refusal field (str "not a blob reference: " (:error reference)))}
      :else
      (let [{:keys [subject-key subject-field]} declared]
        (if (and subject-key subject-field)
          (if-let [v (q/scalar->string (q/field-value payload subject-field))]
            {:field field :reference reference :subject [subject-key v]}
            {:refusal (refusal field (str "the payload names no subject in " (json/write-ordered subject-field)))})
          {:field field :reference reference :subject nil})))))

(defn claims
  "The references in the payload text, each checked against the type's
  declared blob fields - skilj's `declared_blob_refs`: a `$blob` in an
  undeclared field, one that isn't a reference, or one in a field whose
  subject the payload doesn't name refuses the payload. Pure; cheap when
  the text can't hold one. `:event-sequence` set on each, for an event."
  [fields ^String payload-json & [event-sequence]]
  (if (or (nil? payload-json) (not (may-hold-blob-key? payload-json)))
    []
    (let [payload (try (json/read-str payload-json)
                       (catch Exception e (fail :payload-decode-failed (str "could not decode the payload: " (.getMessage e)))))]
      (mapv (fn [found]
              (let [{:keys [refusal] :as claim} (declared-ref fields found payload)]
                (when refusal (throw refusal))
                (assoc claim :event-sequence event-sequence)))
            (find-refs payload)))))

(defn valid-claims
  "The valid declared references in the parsed payload, skipping undeclared
  fields, malformed references and fields whose subject is missing - what a
  parked delivery pins (skilj's `valid_declared_blob_refs`)."
  [fields payload]
  (if (empty? fields)
    []
    (vec (remove :refusal (map #(declared-ref fields % payload) (find-refs payload))))))

;; --- validating declarations ----------------------------------------------------------

(defn- paths-overlap? [^String a ^String b]
  (or (= a b) (str/starts-with? a (str b ".")) (str/starts-with? b (str a "."))))

(defn- pointer [root ^String p]
  (reduce (fn [node token]
            (let [t (-> token (str/replace "~1" "/") (str/replace "~0" "~"))]
              (cond (map? node) (if (contains? node t) (get node t) (reduced nil))
                    (sequential? node) (if-let [i (parse-long t)]
                                         (if (< -1 i (count node)) (nth node i) (reduced nil))
                                         (reduced nil))
                    :else (reduced nil))))
          root
          (if (= "" p) [] (rest (str/split p #"/" -1)))))

(defn- alternatives
  "A schema node and everything it stands for: `$ref`, `anyOf`/`oneOf`/
  `allOf` and `items`, at most 8 references deep."
  [root node depth]
  (into [node]
        (when (< depth 8)
          (concat
           (when-let [target (let [r (when (map? node) (get node "$ref"))]
                               (when (and (string? r) (str/starts-with? r "#"))
                                 (pointer root (subs r 1))))]
             (alternatives root target (inc depth)))
           (mapcat (fn [k] (let [options (when (map? node) (get node k))]
                             (when (sequential? options) (mapcat #(alternatives root % (inc depth)) options))))
                   ["anyOf" "oneOf" "allOf"])
           (when-let [items (when (map? node) (get node "items"))]
             (alternatives root items (inc depth)))))))

(defn- schema-has-path? [root node path]
  (if (empty? path)
    true
    (boolean (some (fn [n] (when-let [next (when (map? n) (let [props (get n "properties")]
                                                          (when (and (map? props) (contains? props (first path)))
                                                            (get props (first path)))))]
                             (schema-has-path? root next (rest path))))
                   (alternatives root node 0)))))

(defn- invalid [why]
  (ex-info (str "invalid blob field: " why) {:skilj/error :invalid-blob-field "0" why}))

(defn problems
  "Every problem skilj refuses about a type's blob fields, field by field in
  declaration order (`blob_field_problems`): `[[ex-info [field]] ..]`. The
  first is the one registration refuses with. `schema-text` nil skips the
  rules that read the schema."
  [schema-text fields sensitive-fields]
  (if (empty? fields)
    []
    (let [root (when schema-text (try (json/read-str schema-text) (catch Exception _ ::invalid)))]
      (if (= ::invalid root)
        [[(invalid "the schema is not valid JSON") []]]
        (let [has? (fn [path] (or (nil? schema-text) (schema-has-path? root root (str/split path #"\." -1))))]
          (first
           (reduce
            (fn [[out seen] {:keys [field subject-key subject-field]}]
              (let [field (or field "")
                    push (fn [out e] (conj out [e [field]]))]
                (if (= "" field)
                  [(push out (invalid "a blob field names no field")) seen]
                  (let [show (json/write-ordered field)
                        out (cond-> out
                              (contains? seen field) (push (invalid (str "blob field " show " is declared twice")))
                              (not (has? field)) (push (invalid (str "the schema has no field " show))))
                        out (cond
                              (and (nil? subject-key) (nil? subject-field)) out
                              (and subject-key subject-field)
                              (cond-> out
                                (= "" subject-key)
                                (push (invalid (str "blob field " show " has an empty subject")))
                                (and (not= "" subject-key) (= enc/reserved-subject-key subject-key))
                                (push (ex-info "the subject key \"secret\" is reserved for secrets"
                                               {:skilj/error :subject-key-reserved}))
                                (not (has? subject-field))
                                (push (invalid (str "the schema has no subject field " (json/write-ordered subject-field)))))
                              :else (push out (invalid (str "blob field " show " sets only half of its subject"))))
                        out (if-let [s (some #(when (paths-overlap? (:field %) field) %) sensitive-fields)]
                              (push out (invalid (str "blob field " show " overlaps sensitive field "
                                                      (json/write-ordered (:field s))
                                                      "; declare the subject on the blob field")))
                              out)]
                    [out (conj seen field)]))))
            [[] #{}]
            fields)))))))

(defn check!
  "skilj's `validate_blob_fields`: throws the first problem."
  [schema-text fields sensitive-fields]
  (when-let [[e] (first (problems schema-text fields sensitive-fields))] (throw e)))

(defn subjects-unchanged?
  "What re-registration refuses: giving a blob field with a subject another
  one, or none (`blob_subjects_unchanged`). Adding a subject is allowed."
  [existing new]
  (every? (fn [old]
            (or (nil? (:subject-key old))
                (every? #(or (not= (:field %) (:field old))
                             (and (= (:subject-key %) (:subject-key old))
                                  (= (:subject-field %) (:subject-field old))))
                        new)))
          existing))

(def subject-changed-error
  "Re-registration changing or removing a blob field's subject."
  (delay (invalid "a blob field's subject can't change or be removed")))

(defn keep-stored-subjects
  "This instance's blob fields plus any stored one with a subject it doesn't
  declare: startup never weakens a protection (skilj's
  `keep_stored_blob_subjects`)."
  [ours stored]
  (reduce (fn [kept f]
            (if (and (:subject-key f) (not-any? #(= (:field f) (:field %)) kept)) (conj kept f) kept))
          (vec ours) stored))

;; --- frames -------------------------------------------------------------------------

(def frame-plaintext "Plaintext bytes in one frame." (* 64 1024))
(def frame-overhead "What a frame adds: its nonce and tag." (+ 12 16))

(defn- frame-aad ^bytes [^String blob-id index last?]
  (let [id (.getBytes blob-id StandardCharsets/UTF_8)]
    (-> (ByteBuffer/allocate (+ 9 (alength id)))
        (.putLong (long index))
        (.put (byte (if last? 1 0)))
        (.put id)
        (.array))))

(defn seal-frame
  "skilj's `seal_blob_frame`: nonce, then ciphertext and tag."
  ^bytes [^bytes data-key blob-id index last? ^bytes plaintext]
  (let [nonce (enc/random-bytes 12)
        c (Cipher/getInstance "AES/GCM/NoPadding")]
    (.init c Cipher/ENCRYPT_MODE (SecretKeySpec. data-key "AES") (GCMParameterSpec. 128 nonce))
    (.updateAAD c (frame-aad blob-id index last?))
    (let [sealed (.doFinal c plaintext)
          out (byte-array (+ 12 (alength sealed)))]
      (System/arraycopy nonce 0 out 0 12)
      (System/arraycopy sealed 0 out 12 (alength sealed))
      out)))

(defn open-frame
  "skilj's `open_blob_frame`, refusing a frame that isn't this blob's frame
  at this place."
  ^bytes [^bytes data-key blob-id index last? ^bytes frame]
  (when (< (alength frame) frame-overhead)
    (throw (IOException. "AEAD decryption failed - corrupted or tampered ciphertext, or the wrong key")))
  (try
    (let [c (Cipher/getInstance "AES/GCM/NoPadding")]
      (.init c Cipher/DECRYPT_MODE (SecretKeySpec. data-key "AES")
             (GCMParameterSpec. 128 (java.util.Arrays/copyOfRange frame 0 12)))
      (.updateAAD c (frame-aad blob-id index last?))
      (.doFinal c frame 12 (- (alength frame) 12)))
    (catch Exception _
      (throw (IOException. "AEAD decryption failed - corrupted or tampered ciphertext, or the wrong key")))))

(defn stored-size
  "How many bytes `plaintext-size` bytes take once framed; an empty blob is
  one empty frame."
  [plaintext-size]
  (let [frames (max 1 (quot (+ plaintext-size (dec frame-plaintext)) frame-plaintext))]
    (+ plaintext-size (* frames frame-overhead))))

(defn frame-count [stored]
  (max 1 (quot (+ stored (dec (+ frame-plaintext frame-overhead))) (+ frame-plaintext frame-overhead))))

(defn plaintext-size [stored] (max 0 (- stored (* (frame-count stored) frame-overhead))))

;; --- streams --------------------------------------------------------------------------

(defn- chunk-stream
  "An InputStream over the chunks `next-chunk` returns (a byte array, or nil
  at the end); it may throw IOException."
  ^InputStream [next-chunk]
  (let [state (volatile! {:buf (byte-array 0) :pos 0 :done false})
        fill! (fn []
                (loop []
                  (let [{:keys [^bytes buf pos done]} @state]
                    (cond done false
                          (< pos (alength buf)) true
                          :else (if-let [b (next-chunk)]
                                  (do (vreset! state {:buf b :pos 0 :done false}) (recur))
                                  (do (vswap! state assoc :done true) false))))))]
    (proxy [InputStream] []
      (read
        ([^bytes b] (.read ^InputStream this b 0 (alength b)))
        ([]
         (if (fill!)
           (let [{:keys [^bytes buf pos]} @state]
             (vswap! state update :pos inc)
             (bit-and (aget buf pos) 0xff))
           -1))
        ([^bytes b off len]
         (cond (zero? len) 0
               (fill!) (let [{:keys [^bytes buf pos]} @state
                             n (min len (- (alength buf) pos))]
                         (System/arraycopy buf pos b off n)
                         (vswap! state update :pos + n)
                         n)
               :else -1))))))

(defn- hex [^bytes b] (apply str (map #(format "%02x" (bit-and % 0xff)) b)))

(defn- too-large [limit]
  (ex-info (str "this blob is larger than the " limit " bytes a blob may hold")
           {:skilj/error :blob-too-large :limit limit}))

(defn read-limited
  "All of `in`, refusing past `max-bytes` (`:blob-too-large`): `{:bytes
  :size :sha256}`, the SHA-256 lowercase hex."
  [^InputStream in max-bytes]
  (let [digest (MessageDigest/getInstance "SHA-256")
        out (ByteArrayOutputStream.)
        buf (byte-array 65536)]
    (loop [size 0]
      (let [n (.read in buf)]
        (if (neg? n)
          {:bytes (.toByteArray out) :size size :sha256 (hex (.digest digest))}
          (let [size (+ size n)]
            (when (> size max-bytes) (throw (too-large max-bytes)))
            (.update digest buf 0 n)
            (.write out buf 0 n)
            (recur size)))))))

(defn- encrypting-stream
  "`in` cut into frames sealed under `data-key`; a frame is sealed once it is
  known whether more follows."
  ^InputStream [^InputStream in data-key blob-id]
  (let [in (PushbackInputStream. in 1)
        index (volatile! 0)
        done (volatile! false)]
    (chunk-stream
     (fn []
       (when-not @done
         (let [plain (.readNBytes in (int frame-plaintext))
               next (.read in)
               last? (neg? next)]
           (when-not last? (.unread in next))
           (when last? (vreset! done true))
           (let [frame (seal-frame data-key blob-id @index last? plain)]
             (vswap! index inc)
             frame)))))))

(defn- verifying-stream
  "`in` passed through, its size and SHA-256 checked: an IOException at the
  end, or past `size`, when they aren't the reference's."
  ^InputStream [^InputStream in size sha256 blob-id]
  (let [digest (MessageDigest/getInstance "SHA-256")
        seen (volatile! 0)
        buf (byte-array 65536)
        mismatch #(IOException. (str "blob " blob-id " does not match its reference: " %1 " bytes, sha256 " %2))]
    (chunk-stream
     (fn []
       (let [n (.read in buf)]
         (if (neg? n)
           (let [got (hex (.digest digest))]
             (when-not (and (= @seen size) (= got sha256)) (throw (mismatch @seen got)))
             nil)
           (do (vswap! seen + n)
               (when (> @seen size) (throw (mismatch @seen "(unfinished)")))
               (.update digest buf 0 n)
               (java.util.Arrays/copyOf buf n))))))))

(defn- decrypting-stream
  "Plaintext from a blob's stored frames: each frame's tag checked before any
  of it is served, and the last one only once `in` ended cleanly."
  ^InputStream [^InputStream in data-key blob-id stored]
  (let [frames (frame-count stored)
        index (volatile! 0)
        size (+ frame-plaintext frame-overhead)]
    (chunk-stream
     (fn []
       (let [i @index]
         (when (< i frames)
           (let [last? (= (inc i) frames)
                 frame (if last? (.readAllBytes in) (.readNBytes in (int size)))]
             (when (and last? (> (alength frame) size))
               (throw (IOException. (str "blob " blob-id " has bytes after its last frame"))))
             (vswap! index inc)
             (open-frame data-key blob-id i last? frame))))))))

;; --- stores -------------------------------------------------------------------------

(defprotocol BlobStore
  "Where blob bytes are kept, keyed by bounded context so its deletion finds
  them - skilj's `BlobStore`. It only ever sees opaque bytes."
  (put-bytes! [store context id in max-bytes]
    "Stores the InputStream's bytes as blob `id`, refusing more than
    `max-bytes`: `{:storage-key :size :sha256}`.")
  (open-bytes [store context storage-key] "The bytes stored at `storage-key`, an InputStream.")
  (delete-bytes! [store context storage-key] "Removes them; something already gone isn't an error."))

(def ^:private read-chunk-bytes (* 1024 1024))

(defrecord PostgresBlobStore [ds]
  BlobStore
  (put-bytes! [_ context id in max-bytes]
    (let [{:keys [bytes size sha256]} (read-limited in max-bytes)]
      (db/execute! ds [(str "INSERT INTO " (db/schema-ident context) ".blob_bytes (storage_key, bytes) VALUES (?, ?)")
                       id bytes])
      {:storage-key id :size size :sha256 sha256}))
  (open-bytes [_ context storage-key]
    (let [s (db/schema-ident context)
          length (or (:n (db/query-one ds [(str "SELECT octet_length(bytes)::bigint AS n FROM " s ".blob_bytes"
                                                " WHERE storage_key = ?") storage-key]))
                     (fail :blob-store-error (str "no bytes stored at " (json/write-ordered storage-key))
                           {"0" (str "no bytes stored at " (json/write-ordered storage-key))}))
          offset (volatile! 0)]
      (chunk-stream
       (fn []
         (when (< @offset length)
           (let [chunk (try (:b (db/query-one ds [(str "SELECT substring(bytes FROM ?::int FOR ?::int) AS b FROM " s
                                                       ".blob_bytes WHERE storage_key = ?")
                                                  (inc @offset) read-chunk-bytes storage-key]))
                            (catch Exception e (throw (IOException. e))))]
             (vswap! offset + read-chunk-bytes)
             (or chunk (throw (IOException. (str "blob bytes at " storage-key " disappeared"))))))))))
  (delete-bytes! [_ context storage-key]
    (try (db/execute! ds [(str "DELETE FROM " (db/schema-ident context) ".blob_bytes WHERE storage_key = ?") storage-key])
         (catch java.sql.SQLException e
           ;; The bounded context was deleted: the bytes went with its schema.
           (when-not (#{"42P01" "3F000"} (.getSQLState e)) (throw e))))
    nil))

(defn postgres-store
  "The built-in store: the bytes in the bounded context's own `blob_bytes`
  table, as skilj's `PostgresBlobStore` keeps them. An upload is held in
  memory while it is hashed and stored; a read streams a megabyte at a time."
  [ds]
  (->PostgresBlobStore ds))

;; --- uploading and reading ------------------------------------------------------------

(defn- ->input-stream ^InputStream [x]
  (cond (instance? InputStream x) x
        (bytes? x) (java.io.ByteArrayInputStream. x)
        (string? x) (java.io.ByteArrayInputStream. (.getBytes ^String x StandardCharsets/UTF_8))
        :else (throw (IllegalArgumentException. "a blob's bytes are an InputStream, a byte array or a string"))))

(defn upload!
  "Stores `bytes` (an InputStream, a byte array or a string) as a new,
  pending blob of `context` and returns the reference a payload can carry -
  skilj's `upload_blob`. With `:subject-key` and `:subject-value`, the store
  only sees frames sealed under the subject's data key (provisioned when it
  has none), and the reference's `sha256` is of those stored bytes. Nothing
  references it yet, so a failure after the bytes are stored removes them
  again where it can. `opts`: `:max-bytes`, `:subject-key`,
  `:subject-value`, `:key-service`, `:now` (an Instant)."
  [ds store context media-type bytes {:keys [max-bytes subject-key subject-value key-service now]
                                      :or {max-bytes default-max-blob-bytes}}]
  (let [id (ids/token-id)
        now (or now (Instant/now))
        encrypted? (some? subject-key)
        generation (when encrypted?
                     (when (= enc/reserved-subject-key subject-key)
                       (fail :subject-key-reserved "the subject key \"secret\" is reserved"))
                     (enc/generation ds context))
        in (->input-stream bytes)
        [in limit] (if encrypted?
                     (do (when-not key-service
                           (fail :encryption-master-key-not-configured
                                 "a blob with a subject is encrypted, but no key provider was configured (SkiljBuilder::key_provider)"))
                         [(encrypting-stream in (:data-key (enc/provision! key-service ds context subject-key subject-value)) id)
                          (stored-size max-bytes)])
                     [in max-bytes])
        stored (try (put-bytes! store context id in limit)
                    (catch clojure.lang.ExceptionInfo e
                      ;; The caller's limit, not the framed one the store checked.
                      (if (= :blob-too-large (:skilj/error (ex-data e))) (throw (too-large max-bytes)) (throw e))))
        size (if encrypted? (plaintext-size (:size stored)) (:size stored))
        insert [(str "INSERT INTO " (db/schema-ident context) ".blobs (id, sha256, size, media_type, storage_key,"
                     " state, subject_key, subject_value, created_at, grace_from)"
                     " VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)")
                id (:sha256 stored) size media-type (:storage-key stored) subject-key subject-value (odt now) (odt now)]]
    (try
      (if generation
        (jdbc/with-transaction [tx ds]
          (enc/lock-generation! tx context generation)
          (db/execute! tx insert))
        (db/execute! ds insert))
      (catch Exception e
        (try (delete-bytes! store context (:storage-key stored))
             (catch Exception cleanup
               (log/warnf "skilj: an uploaded blob's bytes in %s could not be removed after its row failed to insert: %s"
                          context (.getMessage cleanup))))
        (throw e)))
    (array-map "$blob" id "sha256" (:sha256 stored) "size" size "media_type" media-type)))

(def ^:private columns
  "id, sha256, size, media_type, storage_key, state, created_at, subject_key, subject_value")

(defn- row->record [row]
  (when row
    {:reference (array-map "$blob" (:id row) "sha256" (:sha256 row) "size" (:size row) "media_type" (:media_type row))
     :state (:state row)
     :storage-key (:storage_key row)
     :created-at (db/->instant (:created_at row))
     :subject (when (and (:subject_key row) (:subject_value row)) [(:subject_key row) (:subject_value row)])}))

(defn blob
  "A stored blob's metadata, or nil: `{:reference :state :storage-key
  :created-at :subject}`."
  [connectable context id]
  (row->record (db/query-one connectable [(str "SELECT " columns " FROM " (db/schema-ident context) ".blobs WHERE id = ?") id])))

(defn- live? [record] (contains? #{"pending" "referenced"} (:state record)))

(defn read-blob
  "A blob's bytes: `{:reference .. :stream InputStream}`, the stored bytes'
  hash and size checked as they pass, and each frame's tag for a blob with
  a subject - the stream ends in an IOException rather than serve bytes
  that aren't the ones the reference names. nil when `context` has no such
  blob, it was deleted, or its subject was forgotten. Access checks are the
  caller's - skilj's `read_blob`."
  [ds store context id key-service]
  (when-let [record (blob ds context id)]
    (when (live? record)
      (let [data-key (when-let [[k v] (:subject record)]
                       (when-not key-service
                         (fail :encryption-master-key-not-configured
                               "a blob with a subject is encrypted, but no key provider was configured (SkiljBuilder::key_provider)"))
                       (or (enc/active-data-key key-service ds context k v) ::forgotten))]
        (when-not (= ::forgotten data-key)
          (let [{:strs [size sha256]} (:reference record)
                stored (if data-key (stored-size size) size)
                verified (verifying-stream (open-bytes store context (:storage-key record)) stored sha256 id)]
            {:reference (:reference record)
             :stream (if data-key (decrypting-stream verified data-key id stored) verified)}))))))

;; --- claims ------------------------------------------------------------------------

(defn command-claims
  "The references in a command's stored payload and in each event it
  appends (`[{:event-type :payload-json :sequence}]` with the event types'
  blob fields in `fields-of-type`)."
  [command-fields command-payload-json events fields-of-type]
  (into (claims command-fields command-payload-json)
        (mapcat (fn [{:keys [event-type payload-json sequence]}]
                  (claims (fields-of-type event-type) payload-json sequence)))
        events))

(defn- fetch-records [tx context ids lock]
  (if (empty? ids)
    {}
    (into {} (map (fn [r] (let [rec (row->record r)] [(get-in rec [:reference "$blob"]) rec])))
          (db/query tx [(str "SELECT " columns " FROM " (db/schema-ident context) ".blobs WHERE id = ANY(?)"
                             " ORDER BY id " lock)
                        (into-array String (distinct ids))]))))

(defn- claim-refusal [{:keys [reference subject]} stored]
  (let [record (get stored (get reference "$blob"))]
    (cond (nil? record) "this bounded context has no such blob"
          (not (live? record)) "the blob was deleted"
          (not= (:reference record) reference) "its size, sha256 or media type differs from the stored blob's"
          (not= (:subject record) subject) "the blob's subject differs from the one this field declares")))

(defn check-claims!
  "Refuses an append whose claims name a blob `context` doesn't have, has
  deleted, or holds with another size, hash, media type or subject - on the
  append's transaction, under its write lock, the rows locked FOR SHARE
  until it commits (skilj's `check_blob_claims`). No query without claims."
  [tx context claims]
  (when (seq claims)
    (let [stored (fetch-records tx context (map #(get-in % [:reference "$blob"]) claims) "FOR SHARE")]
      (doseq [c claims]
        (when-let [reason (claim-refusal c stored)]
          (throw (refusal (:field c) reason)))))))

(defn record-claims!
  "Records the claims once the append wrote its rows - `command-id` the
  command row's id, for a claim in a command's own payload - and marks each
  blob referenced (skilj's `record_blob_claims`). `claims` may carry their
  own `:command-id` and `:at` (a batch)."
  [tx context claims command-id ^OffsetDateTime now]
  (when (seq claims)
    (let [s (db/schema-ident context)]
      (db/execute! tx [(str "WITH input AS (SELECT u.blob_id, u.event_sequence, u.command_id, u.field, u.referenced_at, u.ord"
                            " FROM unnest(?::text[], ?::bigint[], ?::bigint[], ?::text[], ?::text[]::timestamptz[])"
                            " WITH ORDINALITY AS u(blob_id, event_sequence, command_id, field, referenced_at, ord)),"
                            " recorded AS (INSERT INTO " s ".blob_references (blob_id, event_sequence, command_id, field)"
                            " SELECT blob_id, event_sequence, command_id, field FROM input),"
                            " first_ref AS (SELECT DISTINCT ON (blob_id) blob_id, referenced_at FROM input ORDER BY blob_id, ord)"
                            " UPDATE " s ".blobs b SET state = 'referenced', referenced_at = first_ref.referenced_at"
                            " FROM first_ref WHERE b.id = first_ref.blob_id AND b.state = 'pending'")
                       (into-array String (map #(get-in % [:reference "$blob"]) claims))
                       (into-array Long (map #(some-> (:event-sequence %) long) claims))
                       (into-array Long (map #(when-not (:event-sequence %) (some-> (or (:command-id %) command-id) long))
                                             claims))
                       (into-array String (map :field claims))
                       (into-array String (map #(str (or (:at %) now)) claims))]))))

(defn hold!
  "The first half of pinning, before the holder's row is written: locks the
  blobs in id order and restarts a pending one's grace period (skilj's
  `hold_blobs_for_pin`)."
  [tx context ids ^OffsetDateTime now]
  (when (seq ids)
    (let [s (db/schema-ident context)]
      (db/execute! tx [(str "WITH held AS (SELECT id FROM " s ".blobs WHERE id = ANY(?) ORDER BY id FOR UPDATE)"
                            " UPDATE " s ".blobs b SET grace_from = ? FROM held WHERE b.id = held.id AND b.state = 'pending'")
                       (into-array String ids) now]))))

(defn hold-valid!
  "Locks the claimed blobs FOR UPDATE, keeps the distinct ids that verify
  against the stored blobs, and holds those (skilj's
  `filter_and_hold_blobs_for_pin`). Returns the ids."
  [tx context claims now]
  (if (empty? claims)
    []
    (let [stored (fetch-records tx context (map #(get-in % [:reference "$blob"]) claims) "FOR UPDATE")
          verified (vec (distinct (keep #(when-not (claim-refusal % stored) (get-in % [:reference "$blob"])) claims)))]
      (hold! tx context verified now)
      verified)))

(defn pin!
  "The second half, once the holder's row is written, in the same
  transaction (skilj's `pin_held_blobs`). `holder-kind` is
  \"parked_delivery\" or \"command_proposal\"."
  [tx context holder-kind holder-id ids]
  (when (seq ids)
    (let [s (db/schema-ident context)]
      (db/execute! tx [(str "INSERT INTO " s ".blob_pins (blob_id, holder_kind, holder_id)"
                            " SELECT id, ?, ? FROM " s ".blobs WHERE id = ANY(?) ON CONFLICT DO NOTHING")
                       holder-kind holder-id (into-array String ids)]))))

;; --- collection ---------------------------------------------------------------------

(defn collect!
  "One pass of orphan collection in `context`, at most `limit` blobs of each
  kind - skilj's `collect_blobs`: pins whose holder is gone dropped (their
  blobs given a fresh grace period), pending unpinned blobs whose grace
  began before `cutoff` deleted, and the bytes of deleted blobs removed from
  the store. Returns `{:orphans :bytes-removed :failed}`."
  [ds store context ^Instant cutoff ^Instant now limit]
  (let [s (db/schema-ident context)]
    (db/execute! ds [(str "WITH dead AS (DELETE FROM " s ".blob_pins pin WHERE"
                          " (pin.holder_kind = 'parked_delivery' AND NOT EXISTS (SELECT 1 FROM " s ".parked_deliveries p"
                          " WHERE p.id::text = pin.holder_id))"
                          " OR (pin.holder_kind = 'command_proposal' AND NOT EXISTS (SELECT 1 FROM " s ".command_proposals c"
                          " WHERE c.id = pin.holder_id AND c.status IN ('pending', 'approving')))"
                          " RETURNING pin.blob_id)"
                          " UPDATE " s ".blobs SET grace_from = ? WHERE id IN (SELECT blob_id FROM dead) AND state = 'pending'")
                     (odt now)])
    (let [orphans (:next.jdbc/update-count
                   (first (db/execute! ds [(str "UPDATE " s ".blobs SET state = 'deleted', deleted_at = ? WHERE id IN ("
                                                "SELECT b.id FROM " s ".blobs b WHERE b.state = 'pending' AND b.grace_from < ?"
                                                " AND NOT EXISTS (SELECT 1 FROM " s ".blob_pins pin WHERE pin.blob_id = b.id)"
                                                " ORDER BY b.grace_from LIMIT ? FOR UPDATE SKIP LOCKED)")
                                           (odt now) (odt cutoff) limit])))
          to-remove (db/query ds [(str "SELECT id, storage_key FROM " s ".blobs WHERE state = 'deleted'"
                                       " AND bytes_removed_at IS NULL LIMIT ?") limit])]
      (reduce (fn [acc {:keys [id storage_key]}]
                (if (try (delete-bytes! store context storage_key) true
                         (catch Exception e
                           (log/warnf "skilj: a deleted blob's bytes (%s in %s) could not be removed; trying again next pass: %s"
                                      id context (.getMessage e))
                           false))
                  (do (db/execute! ds [(str "UPDATE " s ".blobs SET bytes_removed_at = ? WHERE id = ?") (odt now) id])
                      (update acc :bytes-removed inc))
                  (update acc :failed inc)))
              {:orphans (or orphans 0) :bytes-removed 0 :failed 0}
              to-remove))))

(defn collect-deleted-contexts!
  "Removes at most `limit` blobs' bytes deleted bounded contexts left behind
  (`blob_deletions`), a row going only once its bytes have - skilj's
  `collect_deleted_contexts`. Returns how many."
  [ds store limit]
  (reduce (fn [n {:keys [bounded_context storage_key]}]
            (if (try (delete-bytes! store bounded_context storage_key) true
                     (catch Exception e
                       (log/warnf "skilj: a deleted bounded context's blob could not be removed; trying again next pass: %s"
                                  (.getMessage e))
                       false))
              (do (db/execute! ds ["DELETE FROM blob_deletions WHERE bounded_context = ? AND storage_key = ?"
                                   bounded_context storage_key])
                  (inc n))
              n))
          0
          (db/query ds ["SELECT bounded_context, storage_key FROM blob_deletions ORDER BY requested_at LIMIT ?" limit])))

(defn collect-all!
  "One collection pass over every bounded context, then over what deleted
  ones left behind - skilj's blob collection task. `grace` a Duration."
  [ds store ^Duration grace]
  (let [now (Instant/now)
        cutoff (.minus now grace)]
    (doseq [{:keys [name]} (db/query ds ["SELECT name FROM bounded_contexts ORDER BY name"])]
      (try (when (:present (db/query-one ds ["SELECT to_regclass(?) IS NOT NULL AS present"
                                             (str (db/schema-ident name) ".blobs")]))
             (collect! ds store name cutoff now collection-batch))
           (catch Exception e (log/warnf "skilj: blob collection in %s failed: %s" name (.getMessage e)))))
    (try (collect-deleted-contexts! ds store collection-batch)
         (catch Exception e (log/warnf "skilj: removing a deleted bounded context's blobs failed: %s" (.getMessage e))))))

;; --- who may read -------------------------------------------------------------------

(def ^:private access-page
  "How many references `readable?` looks through per round trip, as skilj's
  `ACCESS_PAGE`."
  100)

(defn reference-page
  "One page of where blob `id` is referenced, after reference row `after`:
  `[{:id :event_sequence :command_id}]`, by id. One row more than a page
  when another page follows, so the last page needs no empty read after it."
  [connectable context id after]
  (db/query connectable [(str "SELECT id, event_sequence, command_id FROM " (db/schema-ident context)
                              ".blob_references WHERE blob_id = ? AND id > ? ORDER BY id LIMIT ?")
                         id after (inc access-page)]))

(defn shows-blob?
  "Whether a rendered payload's text still shows a reference to blob `id`."
  [text id]
  (boolean (some #(= id (get-in % [:reference "$blob"])) (rendered-refs text))))

(defn readable?
  "Whether some record referencing blob `id` shows it once rendered, looked
  through a page of references at a time, as skilj's `blob_access_for_*` do
  (docs/architecture.md §279). `load` is `(fn [conn page] loaded)`: what the
  page's references need, read on `conn` in a few statements for all of
  them. `render-reference` is `(fn [loaded {:keys [event_sequence
  command_id]}] text-or-nil)`: the payload the reader is shown, nil when it
  can't read that record. A page holds its connection only while it reads,
  not while its references are rendered."
  [ds context id load render-reference]
  (loop [after -1]
    (let [[page more? loaded] (with-open [conn (jdbc/get-connection ds)]
                                (let [rows (reference-page conn context id after)
                                      page (vec (take access-page rows))]
                                  [page (> (count rows) access-page) (when (seq page) (load conn page))]))]
      (cond (empty? page) false
            (some #(when-let [text (render-reference loaded %)] (shows-blob? text id)) page) true
            more? (recur (:id (peek page)))
            :else false))))

;; --- parking ------------------------------------------------------------------------

(defn type-fields
  "The blob fields of the stored event or command type (`table`
  \"event_types\" or \"command_types\"), [] when it has none or is gone."
  [connectable context table type-name]
  (fields-of (:b (db/query-one connectable [(str "SELECT blob_fields::text AS b FROM " (db/schema-ident context) "."
                                                 table " WHERE name = ?") type-name]))))

(defn park-holding!
  "Stores a parked delivery and pins the valid declared blobs `payload`
  (parsed) names, in one transaction - skilj's
  `insert_parked_delivery_holding_blobs`: a stored holder always has its
  blobs. `insert` is `(fn [tx] row-id)`, writing the row. Returns its id."
  [ds context fields payload ^OffsetDateTime now insert]
  (jdbc/with-transaction [tx ds]
    (let [ids (hold-valid! tx context (valid-claims fields payload) now)
          id (insert tx)]
      (pin! tx context "parked_delivery" (str id) ids)
      id)))
