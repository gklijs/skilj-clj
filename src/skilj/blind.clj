(ns skilj.blind
  "Blind-index tags, as skilj-core's `blind` module makes them
  (docs/architecture.md §205-§209): a tag whose value is a keyed hash of a
  payload field rather than the field itself, so a consistency query can
  enforce that a value (an email address, a national id) is unique without
  the value being stored.

  A tag is `hex(HMAC-SHA256(constraint key, normalize(value)))`. Each
  constraint - one `(bounded context, tag key)` pair - has its own key,
  derived with HKDF-SHA256 from the process's blind-index root key, so the
  same value hashes differently under two constraints or two bounded
  contexts. Generation `g` of a tag is `HMAC(k_g, tag of g - 1)`: rotating to
  a new root key wraps every stored tag without needing the value.

  A context declares its blind tags under `:blind-tags`:

      {:tag-key \"email\" :normalize skilj.blind/email :normalizer-version 1
       :erasure :keep}                      ; or {:subject-key \"customer\" :subject-tag \"customer\"}

  and maps the field with `{:key \"email\" :field \"email\" :blind true}`."
  (:require [clojure.string :as str]
            [clojure.tools.logging :as log]
            [next.jdbc]
            [skilj.db :as db]
            [skilj.json :as json])
  (:import (java.nio ByteBuffer)
           (java.nio.charset StandardCharsets)
           (javax.crypto Mac)
           (javax.crypto.spec SecretKeySpec)))

;; --- normalizers ------------------------------------------------------------

(defn- rust-whitespace?
  "Rust's `char::is_whitespace`: the Unicode White_Space property, which
  Java's `Character/isWhitespace` doesn't match (it leaves out U+00A0 and
  U+0085 and adds U+001C-U+001F)."
  [^long cp]
  (or (<= 0x09 cp 0x0D) (= cp 0x20) (= cp 0x85) (= cp 0xA0) (= cp 0x1680)
      (<= 0x2000 cp 0x200A) (= cp 0x2028) (= cp 0x2029) (= cp 0x202F) (= cp 0x205F)
      (= cp 0x3000)))

(defn- rust-trim ^String [^String s]
  (let [cps (.toArray (.codePoints s))
        n (alength cps)
        start (loop [i 0] (if (and (< i n) (rust-whitespace? (aget cps i))) (recur (inc i)) i))
        end (loop [i n] (if (and (> i start) (rust-whitespace? (aget cps (dec i)))) (recur (dec i)) i))]
    (String. cps (int start) (int (- end start)))))

(defn email
  "skilj's `normalize::email`: leading and trailing whitespace removed,
  lowercased. Nothing provider-specific: `a.b+x@gmail.com` and
  `ab@gmail.com` stay different addresses."
  ^String [^String value]
  (.toLowerCase (rust-trim value) java.util.Locale/ROOT))

(defn compact-uppercase
  "skilj's `normalize::compact_uppercase`: every whitespace character
  removed, uppercased - for an IBAN or a postcode."
  ^String [^String value]
  (let [sb (StringBuilder.)]
    (.forEach (.codePoints value)
              (reify java.util.function.IntConsumer
                (accept [_ cp]
                  (when-not (rust-whitespace? cp)
                    (.append sb (.toUpperCase (String. (Character/toChars cp)) java.util.Locale/ROOT))))))
    (.toString sb)))

;; --- hashing ----------------------------------------------------------------

(def ^:private ^bytes hkdf-salt (.getBytes "skilj-blind-index-v1" StandardCharsets/UTF_8))
(def ^:private ^bytes fingerprint-label (.getBytes "skilj-blind-index-fingerprint-v1" StandardCharsets/UTF_8))

(defn- hmac ^bytes [^bytes key ^bytes message]
  (let [mac (Mac/getInstance "HmacSHA256")]
    (.init mac (SecretKeySpec. key "HmacSHA256"))
    (.doFinal mac message)))

(defn- utf8 ^bytes [^String s] (.getBytes s StandardCharsets/UTF_8))

(defn- hex ^String [^bytes bs]
  (let [sb (StringBuilder. (* 2 (alength bs)))]
    (doseq [b bs] (.append sb (format "%02x" (bit-and b 0xff))))
    (.toString sb)))

(defn- derive-key
  "HKDF-SHA256 over `root`, 32 bytes out, with `label` ahead of the
  length-prefixed `(bounded-context, tag-key)` as info - skilj's
  `BlindIndexKey::derive`."
  ^bytes [^bytes root ^bytes label ^String bounded-context ^String tag-key]
  (let [prk (hmac hkdf-salt root)
        bc (utf8 bounded-context)
        k (utf8 tag-key)
        info (doto (ByteBuffer/allocate (+ (alength label) 8 (alength bc) 8 (alength k) 1))
               (.put label) (.putLong (alength bc)) (.put bc) (.putLong (alength k)) (.put k)
               (.put (byte 1)))]
    (hmac prk (.array info))))

(defn root-key
  "A blind-index root key from its 32 bytes, or their 64 hex digits."
  ^bytes [k]
  (let [^bytes bs (cond
                    (bytes? k) k
                    (and (string? k) (re-matches #"[0-9a-fA-F]{64}" k))
                    (byte-array (map #(unchecked-byte (Integer/parseInt (apply str %) 16)) (partition 2 k)))
                    :else (throw (ex-info "a blind-index key is 32 bytes, or 64 hex digits"
                                          {:skilj/error :invalid-config})))]
    (when-not (= 32 (alength bs))
      (throw (ex-info "a blind-index key is 32 bytes" {:skilj/error :invalid-config})))
    bs))

(defn- tag-at [^bytes root bounded-context tag-key ^String message]
  (hex (hmac (derive-key root (byte-array 0) bounded-context tag-key) (utf8 message))))

(defn- key-fingerprint [^bytes root bounded-context tag-key ^String previous]
  (hex (hmac (derive-key root fingerprint-label bounded-context tag-key) (utf8 previous))))

;; --- the index --------------------------------------------------------------

(defn index
  "This process's blind index: `keys` the root keys, oldest first (the last
  is the current one), `declarations` `{[context tag-key] declaration}`, and
  `template-of` a function giving the template a tenant was created from (or
  nil). Holds the stored generation of each constraint it has seen."
  [keys declarations template-of]
  {:keys (mapv root-key keys)
   :declarations declarations
   :template-of (or template-of (constantly nil))
   :generations (atom {})})

(defn- declaration-of
  "The declaration hashing `tag-key` in `context`: its own, or its template's."
  [{:keys [declarations template-of]} context tag-key]
  (when declarations
    (or (get declarations [context tag-key])
        (when-let [t (template-of context)]
          (when (not= t context) (get declarations [t tag-key]))))))

(defn declares?
  "Whether this process declares the constraint, itself or through the
  context's template."
  [idx context tag-key]
  (some? (declaration-of idx context tag-key)))

(defn declares-any?
  "Whether this process declares any constraint of `context`."
  [{:keys [declarations template-of] :as idx} context]
  (boolean (and idx (seq declarations)
                (let [t (template-of context)]
                  (some (fn [[c _]] (or (= c context) (= c t))) (keys declarations))))))

(defn current-generation
  "The newest generation this process can hash: one less than its number of
  root keys."
  [idx]
  (max 0 (dec (count (:keys idx)))))

(defn generation
  "The constraint's generation as this process last saw it stored; the
  current generation for one it hasn't seen."
  [idx context tag-key]
  (get @(:generations idx) [context tag-key] (current-generation idx)))

(defn observe-generation!
  "Records the constraint's stored generation; whether it differed from what
  this process hashed with."
  [idx context tag-key g]
  (let [changed (not= g (generation idx context tag-key))]
    (swap! (:generations idx) assoc [context tag-key] g)
    changed))

(defn- error
  "An ex-info with skilj's code; its data also under skilj's placeholder
  names (`tag_key`), which fill the message templates of the wire surfaces."
  [code message data]
  (ex-info message (merge {:skilj/error code} data
                          (into {} (map (fn [[k v]] [(keyword (str/replace (name k) "-" "_")) v])) data))))

(defn not-declared [context tag-key]
  (error :blind-tag-not-declared
         (str "tag key `" tag-key "` of bounded context `" context "` is blind, but this process "
              "declares no BlindTag for it (or has no blind_index_key)")
         {:bounded-context context :tag-key tag-key}))

(defn- key-at ^bytes [idx context tag-key g]
  (or (get (:keys idx) g)
      (throw (error :blind-index-key-not-configured
                    (str "blind tag `" tag-key "` of bounded context `" context "` is at key generation "
                         g ", and this process has no blind_index_key for it")
                    {:bounded-context context :tag-key tag-key :generation g}))))

(defn blind
  "The tag value `value` becomes under the constraint: the hex HMAC-SHA256 of
  its normalized form, keyed for `context`, wrapped up to the constraint's
  generation."
  [idx context tag-key ^String value]
  (let [d (or (declaration-of idx context tag-key) (throw (not-declared context tag-key)))
        g (generation idx context tag-key)]
    (reduce (fn [tag i] (tag-at (key-at idx context tag-key i) context tag-key tag))
            (tag-at (key-at idx context tag-key 0) context tag-key ((:normalize d) value))
            (range 1 (inc g)))))

(defn wrap
  "A tag of generation `g - 1` as generation `g` stores it."
  [idx context tag-key g ^String tag]
  (tag-at (key-at idx context tag-key g) context tag-key tag))

(defn- chain-fingerprint [idx context tag-key g]
  (let [ks (:keys idx)]
    (when (and (seq ks) (< g (count ks)))
      (reduce (fn [fp i] (key-fingerprint (ks i) context tag-key fp))
              (key-fingerprint (ks 0) context tag-key "")
              (range 1 (inc g))))))

(defn fingerprint
  "What `blind_tags.key_fingerprint` stores for the constraint at generation
  `g`: nil when this process doesn't declare it or lacks a key of that
  generation."
  [idx context tag-key g]
  (when (declares? idx context tag-key) (chain-fingerprint idx context tag-key g)))

(defn tenant-fingerprint
  "The fingerprint `tenant` gets for its template's constraint at `g`."
  [idx template tenant tag-key g]
  (when (get (:declarations idx) [template tag-key]) (chain-fingerprint idx tenant tag-key g)))

(defn blinder
  "What `skilj.query/derive-tags` hashes with in `context`: a function of a
  tag key giving nil for a plain key, or a function hashing a value."
  [idx context]
  (when (declares-any? idx context)
    (fn [tag-key]
      (when (declares? idx context tag-key)
        (fn [value] (blind idx context tag-key value))))))

;; --- declarations -----------------------------------------------------------

(defn erasure-json
  "A declaration's `:erasure` as `blind_tags.erasure` stores it."
  [erasure]
  (if (map? erasure)
    {"kind" "with_subject" "subject_key" (:subject-key erasure) "subject_tag" (:subject-tag erasure)}
    {"kind" "keep"}))

(defn- refusal [code message] (error code message {}))

(defn config-refusals
  "skilj's startup refusals of the blind tag declarations of `contexts`
  (`config_refusals`'s `validate_blind_tags`), every one in skilj's order: a
  key is needed; each type maps a declared key blind, an undeclared one
  plainly, and the subject tag of one erased with its subject plainly too;
  and a subject tag may not be blind itself, nor a snapshot keyed by a tag
  erased with its subject. Each is `{:code :message :bounded-context :kind
  :name :fields}`. The previous keys without a current one are refused by
  `previous-keys-refusal`, earlier in skilj's order."
  [contexts has-key?]
  (let [refuse (fn [code message & {:as place}] (merge {:code code :message message :fields []} place))]
    (concat
     (when (and (not has-key?) (some (comp seq :blind-tags) (vals contexts)))
       [(refuse :blind-index-key-missing
                "a BlindTag is declared, but no blind_index_key is configured (:blind-index-key)")])
     (for [[bc {:keys [blind-tags]}] (sort-by key contexts)
           {:keys [tag-key normalize normalizer-version]} blind-tags
           :when (not (and (string? tag-key) (fn? normalize) (integer? normalizer-version)))]
       (refuse :invalid-config (str "blind tag " tag-key " in bounded context " bc
                                    " needs :tag-key, :normalize (a function) and :normalizer-version")
               :bounded-context bc :kind "blind_tag" :name tag-key))
     (for [[bc {:keys [blind-tags event-types command-types]}] (sort-by key contexts)
           :let [declared (into {} (map (juxt :tag-key identity)) blind-tags)]
           [kind {:keys [name tag-mappings]}] (sort-by (fn [[kind t]] [(:name t) kind])
                                                       (concat (map #(vector "event_type" %) event-types)
                                                               (map #(vector "command_type" %) command-types)))
           {:keys [key blind]} tag-mappings
           :let [d (get declared key)
                 why #(str "type " name " in bounded context " bc ": " %)
                 at {:bounded-context bc :kind kind :name name :fields [key]}
                 r (cond
                     (and blind (nil? d))
                     (refuse :blind-tag-not-declared (why (str "tag key " key " is mapped blind, but no BlindTag declares it")))
                     (and (not blind) d)
                     (refuse :blind-tag-mismatch (why (str "tag key " key " is a BlindTag; map it with :blind true")))
                     (and blind (map? (:erasure d))
                          (not (some #(and (= (:key %) (:subject-tag (:erasure d))) (not (:blind %))) tag-mappings)))
                     (refuse :blind-subject-tag-missing
                             (why (str "tag key " key " is erased with its subject, so the type must also map "
                                       "its subject_tag " (:subject-tag (:erasure d)) " plainly"))))]
           :when r]
       (merge r at))
     (for [[bc {:keys [blind-tags snapshots]}] (sort-by key contexts)
           :let [declared (into #{} (map :tag-key) blind-tags)]
           {:keys [tag-key erasure]} (sort-by :tag-key blind-tags)
           :when (map? erasure)
           r (concat
              (when (contains? declared (:subject-tag erasure))
                [(refuse :blind-subject-tag-is-blind
                         (str "blind tag " tag-key " in bounded context " bc ": its subject_tag "
                              (:subject-tag erasure) " is itself blind")
                         :bounded-context bc :kind "blind_tag" :name tag-key)])
              (for [s (sort (keep #(when (= tag-key (:tag-key %)) (:name %)) snapshots))]
                (refuse :blind-snapshot-conflict
                        (str "snapshot " s " in bounded context " bc " is keyed by blind tag " tag-key
                             ", which is erased with its subject: the snapshot's rows would keep the hash")
                        :bounded-context bc :kind "snapshot" :name s)))]
       r))))

(defn previous-keys-refusal
  "skilj's refusal of previous blind-index keys without a current one to
  rotate to, or nil."
  [has-key? previous-keys?]
  (when (and previous-keys? (not has-key?))
    {:code :blind-index-key-missing :fields []
     :message "previous_blind_index_keys is configured without a blind_index_key to rotate to"}))

(defn check-config!
  "Throws the first of skilj's startup refusals of the blind tag declarations
  of `contexts` (see `config-refusals`)."
  [contexts has-key? previous-keys?]
  (when-let [{:keys [code message]} (or (previous-keys-refusal has-key? previous-keys?)
                                        (first (config-refusals contexts has-key?)))]
    (throw (refusal code message))))

;; --- what's stored ----------------------------------------------------------

(defn stored
  "The bounded context's stored blind tags: `[{:tag-key :normalizer-version
  :key-fingerprint :key-generation :erasure}]`, by tag key."
  [connectable context]
  (mapv (fn [r] {:tag-key (:tag_key r) :normalizer-version (:normalizer_version r)
                 :key-fingerprint (:key_fingerprint r) :key-generation (:key_generation r)
                 :erasure (json/read-str (str (:erasure r)))})
        (db/query connectable [(str "SELECT tag_key, normalizer_version, key_fingerprint, key_generation, erasure"
                                    " FROM " (db/schema-ident context) ".blind_tags ORDER BY tag_key")])))

(defn stored-keys
  "The tag keys `context` stores a blind tag for."
  [connectable context]
  (into #{} (map :tag_key)
        (db/query connectable [(str "SELECT tag_key FROM " (db/schema-ident context) ".blind_tags")])))

(defn refresh-generations!
  "Brings the index's view of `context`'s generations up to date, under the
  context's sequence lock (which a rotation holds while it rewrites).
  Whether any differed from what was hashed with. No query at all for a
  context this process declares no blind tag for."
  [connectable idx context]
  (if-not (declares-any? idx context)
    false
    (reduce (fn [changed {:keys [tag_key key_generation]}]
              (or (observe-generation! idx context tag_key key_generation) changed))
            false
            (db/query connectable [(str "SELECT tag_key, key_generation FROM "
                                        (db/schema-ident context) ".blind_tags")]))))

(defn rotated-error [context]
  (error :blind-tags-rotated
         (str "the blind tags of bounded context `" context "` were rotated meanwhile; retry")
         {:bounded-context context}))

(defn lookup-not-granted [tag-key]
  (error :blind-tag-lookup-not-granted
         (str "looking up blind tag `" tag-key "` by its plaintext value needs a grant that can read "
              "sensitive fields")
         {:tag-key tag-key}))

(defn without-key
  "`tags` (skilj's JSON tag array) without the tags keyed `tag-key`."
  [tags tag-key]
  (filterv #(not= tag-key (get % "key")) tags))

;; --- startup ----------------------------------------------------------------

(defn- missing-relation?
  "Whether `e` says the table or schema is gone: a context deleted since it
  was listed."
  [^Exception e]
  (let [cause (if (instance? java.sql.SQLException e) e (.getCause e))]
    (and (instance? java.sql.SQLException cause)
         (contains? #{"42P01" "3F000"} (.getSQLState ^java.sql.SQLException cause)))))

(defn- stored-tag-problem
  "What startup refuses about `stored-tag` of `context`, declared as
  `declared`, or nil."
  [idx context {:keys [tag-key normalizer-version key-generation key-fingerprint]} declared]
  (cond
    (not= normalizer-version (:normalizer-version declared))
    (error :blind-normalizer-changed
           (str "blind tag `" tag-key "` is stored with normalizer version " normalizer-version
                ", this process declares " (:normalizer-version declared))
           {:tag-key tag-key :stored normalizer-version :declared (:normalizer-version declared)})

    (> key-generation (current-generation idx))
    (error :blind-index-key-not-configured
           (str "blind tag `" tag-key "` of bounded context `" context "` is at key generation "
                key-generation ", and this process has no blind_index_key for it")
           {:bounded-context context :tag-key tag-key :generation key-generation})

    :else
    (do (observe-generation! idx context tag-key key-generation)
        (let [fp (chain-fingerprint idx context tag-key key-generation)]
          (when (and fp key-fingerprint (not= key-fingerprint fp))
            (error :blind-index-key-changed
                   (str "blind tag `" tag-key "` of bounded context `" context "` was hashed with a "
                        "different blind_index_key than this process's")
                   {:bounded-context context :tag-key tag-key}))))))

(defn stored-problems
  "skilj's `stored_blind_tag_problems`: the checks of `check-stored!`, reading
  only, in every bounded context declaring a blind tag or created from a
  template that does. Every problem, not just the first; with `first-only?`,
  as startup asks, it stops reading at the first. Loads each stored
  generation it gets to into `idx`. Returns `{:problems [{:context :tag-key
  :error}] :missing [[context tag-key fingerprint]] :pending [{:context
  :declaring :tag-key :generation}]}`: the refusals (ex-infos), the
  fingerprints startup records, and the constraints behind the current key."
  [ds idx first-only?]
  (let [declarations (:declarations idx)
        declaring (into #{} (map first) (keys declarations))
        stop? (fn [acc] (and first-only? (seq (:problems acc))))
        check-tag (fn [acc context effective {:keys [tag-key key-generation key-fingerprint] :as stored-tag}]
                    (if-let [declared (get declarations [effective tag-key])]
                      (if-let [problem (stored-tag-problem idx context stored-tag declared)]
                        (update acc :problems conj {:context context :tag-key tag-key :error problem})
                        (if-let [fp (chain-fingerprint idx context tag-key key-generation)]
                          (cond-> acc
                            (nil? key-fingerprint) (update :missing conj [context tag-key fp])
                            (< key-generation (current-generation idx))
                            (update :pending conj {:context context :declaring effective :tag-key tag-key
                                                   :generation key-generation}))
                          acc))
                      acc))]
    (if (empty? declarations)
      {:problems [] :missing [] :pending []}
      (reduce (fn [acc {:keys [name dispatch_template]}]
                (let [effective (or dispatch_template name)]
                  (cond
                    (stop? acc) (reduced acc)
                    (not (declaring effective)) acc
                    :else (reduce (fn [acc stored-tag]
                                    (if (stop? acc) (reduced acc) (check-tag acc name effective stored-tag)))
                                  acc
                                  ;; Deleted since the listing.
                                  (try (stored ds name)
                                       (catch Exception e (if (missing-relation? e) [] (throw e))))))))
              {:problems [] :missing [] :pending []}
              (db/query ds ["SELECT name, dispatch_template FROM bounded_contexts ORDER BY name"])))))

(defn check-stored!
  "skilj's `check_stored_blind_tags`: refuses to start when a declared blind
  tag's normalizer version differs from the stored one, its stored
  generation is past this process's keys, or its key fingerprint differs -
  in every bounded context declaring it, or created from a template that
  does. Loads each stored generation into `idx`, records a fingerprint a
  tenant's creator couldn't, and returns the constraints behind the current
  key: `[{:context :declaring :tag-key :generation}]`."
  [ds idx]
  (let [{:keys [problems missing pending]} (stored-problems ds idx true)]
    (when-let [{:keys [error]} (first problems)] (throw error))
    (doseq [[context tag-key fp] missing]
      (db/execute! ds [(str "UPDATE " (db/schema-ident context) ".blind_tags SET key_fingerprint = ?"
                            " WHERE tag_key = ? AND key_fingerprint IS NULL") fp tag-key]))
    pending))

(defn- mapped-in-the-clear? [tx context tag-key]
  (let [s (db/schema-ident context)
        clear (fn [table] (str "EXISTS (SELECT 1 FROM " s "." table " t, jsonb_array_elements(t.tag_mappings) m"
                               " WHERE m->>'key' = ? AND NOT coalesce((m->>'blind')::boolean, false))"))]
    (:in_use (db/query-one tx [(str "SELECT " (clear "event_types") " OR " (clear "command_types") " AS in_use")
                               tag-key tag-key]))))

(defn register-row!
  "skilj's `register_blind_tag`: records a blind tag in `context`'s
  `blind_tags` at `key-generation` with `key-fingerprint` (nil when this
  process can't compute it), or checks it against the stored one - the
  normalizer version must match, and the key fingerprint too when both are
  at the same generation; the erasure is updated. A new key is refused when a
  registered type already maps it in the clear. Under skilj's advisory lock."
  [ds context {:keys [tag-key normalizer-version erasure-text key-generation key-fingerprint]}]
  (let [s (db/schema-ident context)
        g key-generation
        fp key-fingerprint]
    (next.jdbc/with-transaction [tx ds]
      (db/execute! tx ["SELECT pg_advisory_xact_lock(hashtext(?)::bigint)" (str "skilj_blind_tags:" s)])
      (let [row (db/query-one tx [(str "SELECT normalizer_version, key_fingerprint, key_generation FROM " s
                                       ".blind_tags WHERE tag_key = ?") tag-key])
            comparable-fp (when (and row (= g (:key_generation row))) (:key_fingerprint row))]
        (cond
          (and row (not= (:normalizer_version row) normalizer-version))
          (throw (error :blind-normalizer-changed
                        (str "blind tag `" tag-key "` is stored with normalizer version " (:normalizer_version row)
                             ", this process declares " normalizer-version)
                        {:tag-key tag-key :stored (:normalizer_version row) :declared normalizer-version}))
          (and row comparable-fp fp (not= comparable-fp fp))
          (throw (error :blind-index-key-changed
                        (str "blind tag `" tag-key "` of bounded context `" context "` was hashed with a "
                             "different blind_index_key than this process's")
                        {:bounded-context context :tag-key tag-key}))
          row
          (db/execute! tx [(str "UPDATE " s ".blind_tags SET erasure = ?::jsonb,"
                                " key_fingerprint = coalesce(key_fingerprint, ?)"
                                " WHERE tag_key = ? AND (key_fingerprint IS NOT NULL OR key_generation = ?)")
                           erasure-text fp tag-key g])
          (mapped-in-the-clear? tx context tag-key)
          (throw (error :blind-tag-key-in-use
                        (str "tag key `" tag-key "` is already mapped in the clear by a registered type")
                        {:tag-key tag-key (keyword "0") tag-key}))
          :else
          (db/execute! tx [(str "INSERT INTO " s ".blind_tags (tag_key, normalizer_version, key_fingerprint,"
                                " key_generation, erasure, registered_at) VALUES (?, ?, ?, ?, ?::jsonb, ?)")
                           tag-key normalizer-version fp g erasure-text
                           (java.time.OffsetDateTime/now java.time.ZoneOffset/UTC)]))))))

(defn register!
  "Records a declared blind tag of `context` (`register-row!`): a new
  constraint starts at the current key; an existing one keeps its stored
  generation."
  [ds idx context {:keys [tag-key normalizer-version erasure]}]
  (let [g (current-generation idx)]
    (register-row! ds context {:tag-key tag-key :normalizer-version normalizer-version
                               :erasure-text (json/write-str (erasure-json erasure))
                               :key-generation g :key-fingerprint (fingerprint idx context tag-key g)})))

(defn copy-to-tenant!
  "skilj's templating of blind tags: the template's stored blind tags
  recorded for `tenant`, before its types, which map them blind - at the
  template's generation, the tenant's hashes and fingerprint keyed by its
  own name. A process that doesn't declare the template's blind tag leaves
  the fingerprint to one that does."
  [ds idx template tenant]
  (doseq [{:keys [tag-key normalizer-version erasure key-generation]} (stored ds template)]
    (register-row! ds tenant {:tag-key tag-key :normalizer-version normalizer-version
                              :erasure-text (json/write-str erasure) :key-generation key-generation
                              :key-fingerprint (when idx (tenant-fingerprint idx template tenant tag-key key-generation))})
    (when idx (observe-generation! idx tenant tag-key key-generation))))

(defn rotate-one!
  "skilj's `rotate_blind_tag`: rewraps every stored tag of `context`'s blind
  tag `tag-key` from generation `from` to `from + 1` - in `events.tags`, the
  tag dictionary, the commands' `consistency_tags` and query items, and
  snapshot rows - and stores the new generation with its fingerprint. One
  transaction under the context's sequence lock. False, changing nothing,
  when the stored generation isn't `from`."
  [ds idx context tag-key from]
  (let [s (db/schema-ident context)
        to (inc from)
        fp (chain-fingerprint idx context tag-key to)
        keyed (json/write-str [{"key" tag-key}])
        in-query (json/write-str [{"tags" [{"key" tag-key}]}])
        rewrap (fn [column]
                 (str "(SELECT coalesce(jsonb_agg(CASE WHEN t->>'key' = ? AND t->>'value' IS NOT NULL"
                      " THEN jsonb_set(t, '{value}', to_jsonb((SELECT r.new FROM skilj_blind_rotation r"
                      " WHERE r.old = t->>'value'))) ELSE t END ORDER BY x.ord), '[]'::jsonb)"
                      " FROM jsonb_array_elements(" column ") WITH ORDINALITY AS x(t, ord))"))]
    (next.jdbc/with-transaction [tx ds]
      (db/query-one tx [(str "SELECT next_value FROM " s ".sequence FOR UPDATE")])
      (if-not (= from (:key_generation (db/query-one tx [(str "SELECT key_generation FROM " s
                                                              ".blind_tags WHERE tag_key = ? FOR UPDATE") tag-key])))
        false
        (let [old (mapv :v (db/query tx [(str "SELECT tag_value AS v FROM " s ".event_tags"
                                              " WHERE tag_key = ? AND tag_value IS NOT NULL"
                                              " UNION SELECT t->>'value' FROM " s ".commands c,"
                                              " jsonb_array_elements(c.consistency_tags) t"
                                              " WHERE c.consistency_tags @> ?::jsonb AND t->>'key' = ? AND t->>'value' IS NOT NULL"
                                              " UNION SELECT t->>'value' FROM " s ".commands c,"
                                              " jsonb_array_elements(c.consistency_query) item,"
                                              " jsonb_array_elements(coalesce(item->'tags', '[]'::jsonb)) t"
                                              " WHERE c.consistency_query @> ?::jsonb AND t->>'key' = ? AND t->>'value' IS NOT NULL"
                                              " UNION SELECT tag_value FROM " s ".snapshots WHERE tag_key = ?")
                                         tag-key keyed tag-key in-query tag-key tag-key]))
              new (mapv #(wrap idx context tag-key to %) old)]
          (db/execute! tx ["CREATE TEMP TABLE skilj_blind_rotation (old TEXT PRIMARY KEY, new TEXT NOT NULL) ON COMMIT DROP"])
          (db/execute! tx ["INSERT INTO skilj_blind_rotation (old, new) SELECT * FROM unnest(?::text[], ?::text[])"
                           (into-array String old) (into-array String new)])
          (db/execute! tx [(str "UPDATE " s ".events e SET tags = " (rewrap "e.tags") " WHERE e.tags @> ?::jsonb")
                           tag-key keyed])
          (db/execute! tx [(str "INSERT INTO " s ".event_tag_values(tag_key, tag_value)"
                                " SELECT DISTINCT ?, new FROM skilj_blind_rotation ORDER BY 1, 2"
                                " ON CONFLICT (tag_key, tag_value) DO NOTHING") tag-key])
          (db/execute! tx [(str "UPDATE " s ".event_tag_refs refs SET tag_id = fresh.id"
                                " FROM " s ".event_tag_values old, skilj_blind_rotation r, " s ".event_tag_values fresh"
                                " WHERE refs.tag_id = old.id AND old.tag_key = ? AND old.tag_value = r.old"
                                " AND fresh.tag_key = ? AND fresh.tag_value = r.new") tag-key tag-key])
          (db/execute! tx [(str "DELETE FROM " s ".event_tag_values v USING skilj_blind_rotation r"
                                " WHERE v.tag_key = ? AND v.tag_value = r.old"
                                " AND NOT EXISTS (SELECT 1 FROM " s ".event_tag_refs refs WHERE refs.tag_id = v.id OFFSET 0)")
                           tag-key])
          (db/execute! tx [(str "UPDATE " s ".commands c SET consistency_tags = " (rewrap "c.consistency_tags") ","
                                " consistency_query = (SELECT coalesce(jsonb_agg(CASE WHEN q.item ?? 'tags'"
                                " THEN jsonb_set(q.item, '{tags}', " (rewrap "q.item->'tags'") ") ELSE q.item END"
                                " ORDER BY q.ord), '[]'::jsonb)"
                                " FROM jsonb_array_elements(c.consistency_query) WITH ORDINALITY AS q(item, ord))"
                                " WHERE c.consistency_tags @> ?::jsonb OR c.consistency_query @> ?::jsonb")
                           tag-key tag-key keyed in-query])
          (db/execute! tx [(str "UPDATE " s ".snapshots s SET tag_value = r.new FROM skilj_blind_rotation r"
                                " WHERE s.tag_key = ? AND s.tag_value = r.old") tag-key])
          (db/execute! tx [(str "UPDATE " s ".blind_tags SET key_generation = ?, key_fingerprint = ? WHERE tag_key = ?")
                           to fp tag-key])
          (db/execute! tx [(str "UPDATE " s ".registrations_generation SET generation = generation + 1")])
          true)))))

(defn rotate!
  "Rewraps the stored tags of every constraint in `pending` (as
  `check-stored!` returns them) up to this process's current key, one
  generation at a time. Another instance rotating one meanwhile is noticed
  and skipped."
  [ds idx pending]
  (doseq [{:keys [context tag-key generation]} pending]
    (loop [from generation]
      (when (< from (current-generation idx))
        (if (rotate-one! ds idx context tag-key from)
          (do (observe-generation! idx context tag-key (inc from))
              (log/infof "skilj: blind tag %s/%s rotated to key generation %d"
                                           context tag-key (inc from))
              (recur (inc from)))
          (log/infof "skilj: blind tag %s/%s was rotated by another instance meanwhile"
                                       context tag-key))))))

;; --- erasure ----------------------------------------------------------------

(defn forget-subject!
  "`forgetSubject`'s blind-tag half (skilj's `forget_subject_in_blind_tags`,
  §205): for every blind tag of `context` erased with subjects of
  `subject-key`, removes the tag from every event and command whose subject
  tag is `subject-value` - from `events.tags`, the tag index, the commands'
  `consistency_tags` and query items - so the value is free again and no
  hash of it is left. One transaction under the sequence lock. Returns how
  many events lost a tag."
  [ds context subject-key subject-value]
  (let [s (db/schema-ident context)
        erased (db/query ds [(str "SELECT tag_key, erasure->>'subject_tag' AS subject_tag FROM " s ".blind_tags"
                                  " WHERE erasure->>'kind' = 'with_subject' AND erasure->>'subject_key' = ?"
                                  " ORDER BY tag_key") subject-key])]
    (if (empty? erased)
      0
      (next.jdbc/with-transaction [tx ds]
        (db/query-one tx [(str "SELECT next_value FROM " s ".sequence FOR UPDATE")])
        ;; A rotation of these tags holds their rows while it rewrites the
        ;; same events: wait for it here rather than meet it half-way.
        (db/query tx [(str "SELECT 1 FROM " s ".blind_tags WHERE tag_key = ANY(?::text[]) FOR SHARE")
                      (into-array String (map :tag_key erased))])
        (let [changed
              (reduce
               (fn [changed {:keys [tag_key subject_tag]}]
                 (let [carrying (db/query tx [(str "SELECT e.sequence, e.event_type_name, t->>'value' AS value"
                                                   " FROM " s ".events e, jsonb_array_elements(e.tags) t"
                                                   " WHERE e.sequence = ANY(ARRAY(SELECT r.sequence FROM " s ".event_tag_refs r"
                                                   " WHERE r.tag_id = (SELECT id FROM " s ".event_tag_values"
                                                   " WHERE tag_key = ? AND tag_value = ?))) AND t->>'key' = ?")
                                              subject_tag subject-value tag_key])
                       sequences (vec (sort (distinct (map :sequence carrying))))
                       {valued true unvalued false} (group-by #(some? (:value %)) carrying)
                       values (into-array String (map :value valued))]
                   (db/execute! tx [(str "UPDATE " s ".events e SET tags = (SELECT coalesce(jsonb_agg(t), '[]'::jsonb)"
                                         " FROM jsonb_array_elements(e.tags) t WHERE t->>'key' <> ?)"
                                         " WHERE e.sequence = ANY(?::bigint[])")
                                    tag_key (into-array Long (map long sequences))])
                   (db/execute! tx [(str "DELETE FROM " s ".event_tag_refs et"
                                         " USING unnest(?::text[], ?::text[], ?::bigint[]) AS x(value, event_type, sequence), "
                                         s ".event_tag_values v"
                                         " WHERE et.tag_id = v.id AND v.tag_key = ? AND v.tag_value = x.value"
                                         " AND et.event_type_name = x.event_type AND et.sequence = x.sequence")
                                    values (into-array String (map :event_type_name valued))
                                    (into-array Long (map (comp long :sequence) valued)) tag_key])
                   (when (seq unvalued)
                     (db/execute! tx [(str "DELETE FROM " s ".event_tag_refs WHERE tag_id = (SELECT id FROM " s
                                           ".event_tag_values WHERE tag_key = ? AND tag_value IS NULL)"
                                           " AND sequence = ANY(?::bigint[])")
                                      tag_key (into-array Long (map (comp long :sequence) unvalued))]))
                   (db/execute! tx [(str "DELETE FROM " s ".event_tag_values v WHERE tag_key = ?"
                                         " AND (tag_value = ANY(?::text[]) OR tag_value IS NULL)"
                                         " AND NOT EXISTS (SELECT 1 FROM " s ".event_tag_refs r WHERE r.tag_id = v.id OFFSET 0)")
                                    tag_key values])
                   (db/execute! tx [(str "UPDATE " s ".commands c SET"
                                         " consistency_tags = (SELECT coalesce(jsonb_agg(t), '[]'::jsonb)"
                                         " FROM jsonb_array_elements(c.consistency_tags) t WHERE t->>'key' <> ?),"
                                         " consistency_query = (SELECT coalesce(jsonb_agg(jsonb_set(item, '{tags}', ("
                                         "SELECT coalesce(jsonb_agg(t), '[]'::jsonb)"
                                         " FROM jsonb_array_elements(coalesce(item->'tags', '[]'::jsonb)) t"
                                         " WHERE t->>'key' <> ?))), '[]'::jsonb)"
                                         " FROM jsonb_array_elements(c.consistency_query) item)"
                                         " WHERE c.consistency_tags @> ?::jsonb")
                                    tag_key tag_key (json/write-str [{"key" subject_tag "value" subject-value}])])
                   (+ changed (count sequences))))
               0 erased)]
          (db/execute! tx [(str "UPDATE " s ".registrations_generation SET generation = generation + 1")])
          changed)))))
