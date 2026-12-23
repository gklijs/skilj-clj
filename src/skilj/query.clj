(ns skilj.query
  "Tags and consistency queries - the pure part of a Dynamic Consistency
  Boundary, ported from skilj's `payload_json`/`event_store` so a command
  derives the same tags and query in Clojure as in Rust.

  A tag mapping is `{:key \"account\" :field \"account_id\"}` (a dotted field
  reaches one level into an object). A tag is `{:key \"account\" :value
  \"a1\"}`, `:value` nil when the payload left the field out.

  A query item mapping is `{:event-types [..] :tag-mappings [..] :latest n}`;
  derived from a payload it becomes a query item `{:event-types [..] :tags
  [..] :latest n}`. An event matches an item when its type is one of the
  item's types (any type when there are none) and it carries every one of the
  item's tags.

  A snapshot item (docs/architecture.md §202) also names a snapshot,
  `:snapshot \"AccountBalance\"`, with one tag mapping keyed by the
  snapshot's tag key and no types or latest: it matches as a tag item does,
  but decide is handed the snapshot's state for the tag value instead of the
  events (see `skilj.snapshots`)."
  (:require [skilj.json :as json]))

;; --- tags -------------------------------------------------------------------

(defn field-value
  "The value at `field` in the parsed (string-keyed) payload: a bare field, or
  `outer.inner` for one level of nesting."
  [payload ^String field]
  (when (map? payload)
    (let [dot (.indexOf field ".")]
      (if (neg? dot)
        (get payload field)
        (let [outer (get payload (subs field 0 dot))]
          (when (map? outer) (get outer (subs field (inc dot)))))))))

(defn scalar->string
  "A JSON scalar as tag value text: a string as-is, a boolean as `true` or
  `false`, a number as serde_json writes it (`skilj.json/number-text`); nil
  for null, objects and arrays."
  [v]
  (cond
    (string? v) v
    (boolean? v) (str v)
    (number? v) (json/number-text v)
    :else nil))

(defn- push-unique [tags tag]
  (if (some #(= % tag) tags) tags (conj tags tag)))

(defn derive-tags
  "The tags `tag-mappings` derive from the parsed payload, in mapping order,
  each distinct tag once. A non-empty array field gives one tag per distinct
  scalar element; anything else gives one tag, valued nil unless it is a
  scalar.

  `blinder` (see `skilj.blind/blinder`) hashes blind tags: given a tag key
  it gives nil for a plain key, or a function hashing a value. A mapping is
  hashed when it is blind or its key is a declared blind tag; a blind mapping
  nobody can hash is refused with `:blind-tag-not-declared`, never stored in
  the clear. `context` names the bounded context in that refusal."
  ([tag-mappings payload] (derive-tags tag-mappings payload nil nil))
  ([tag-mappings payload blinder context]
   (reduce
    (fn [tags {:keys [key field blind]}]
      (let [v (field-value payload field)
            hash (some-> blinder (apply [key]))
            value (cond
                    hash (fn [s] (some-> s hash))
                    blind (fn [s] (if (some? s)
                                    (throw ((requiring-resolve 'skilj.blind/not-declared) context key))
                                    s))
                    :else identity)]
        (if (and (sequential? v) (seq v))
          (reduce (fn [tags el]
                    (if-let [s (scalar->string el)]
                      (push-unique tags {:key key :value (value s)})
                      tags))
                  tags v)
          (push-unique tags {:key key :value (value (scalar->string v))}))))
    []
    tag-mappings)))

;; --- queries ----------------------------------------------------------------

(defn nothing
  "A query item mapping matching no event: as a command type's whole query
  it says decide needs no history, and no event conflicts with it."
  []
  {:event-types [] :tag-mappings [] :latest nil})

(defn snapshot-item
  "A query item mapping reading snapshot `snapshot-name`'s state for the
  value of `tag-key` the payload's `field` derives - skilj's
  `QueryItemMapping::snapshot`."
  [snapshot-name tag-key field]
  {:event-types [] :tag-mappings [{:key tag-key :field field}] :latest nil :snapshot snapshot-name})

(defn derive-query
  "The query items `mappings` derive from the parsed payload. An item one of
  whose mappings derives no tag at all matches nothing. A snapshot item
  derives one item per value its tag mapping derives - a list field names
  several, each with its own state - and an item matching nothing when it
  derives none, or only a tag without a value. `blinder` and `context` as
  for `derive-tags`."
  ([mappings payload] (derive-query mappings payload nil nil))
  ([mappings payload blinder context]
   (into []
         (mapcat
          (fn [{:keys [event-types tag-mappings latest snapshot]}]
            (if snapshot
              (let [tags (filterv :value (derive-tags tag-mappings payload blinder context))]
                (if (empty? tags)
                  [{:event-types [] :tags [] :latest nil :snapshot snapshot}]
                  (mapv (fn [tag] {:event-types [] :tags [tag] :latest nil :snapshot snapshot}) tags)))
              (let [{:keys [underived tags]}
                    (reduce (fn [acc m]
                              (let [derived (derive-tags [m] payload blinder context)]
                                (cond
                                  (empty? derived) (assoc acc :underived true)
                                  (:underived acc) acc
                                  :else (update acc :tags #(reduce push-unique % derived)))))
                            {:underived false :tags []}
                            tag-mappings)]
                [(if underived
                   {:event-types [] :tags [] :latest latest}
                   {:event-types (vec event-types) :tags tags :latest latest})]))))
         mappings)))

(defn event-items
  "The items of `query` that hand decide events: all but its snapshot items,
  whose events are folded into their states instead."
  [query]
  (filterv (complement :snapshot) query))

(defn has-snapshots?
  "Whether `query` holds a snapshot item that can match an event: one whose
  tag derived a value."
  [query]
  (boolean (some #(and (:snapshot %) (seq (:tags %))) query)))

(declare effective-query)

(defn decided-on
  "The items whose events decide is handed: the command's query without its
  snapshot items, or for a type without a query, one item per non-null
  consistency tag - skilj's `decided_on`."
  [consistency-query consistency-tags]
  (if (seq consistency-query)
    (event-items consistency-query)
    (effective-query consistency-query consistency-tags)))

(defn effective-query
  "The query a command is decided with: its own, or without one, one item per
  non-null consistency tag."
  [consistency-query consistency-tags]
  (if (seq consistency-query)
    (vec consistency-query)
    (into [] (comp (filter :value)
                   (map (fn [tag] {:event-types [] :tags [tag] :latest nil})))
          consistency-tags)))

(defn reads-nothing?
  "Whether a declared query can match no event at all."
  [query]
  (and (seq query)
       (every? #(and (empty? (:event-types %)) (empty? (:tags %))) query)))

(defn item-matches? [{:keys [event-types tags]} event]
  (and (or (seq event-types) (seq tags))
       (or (empty? event-types) (some #(= % (:event-type event)) event-types))
       (let [event-tags (set (:tags event))]
         (every? event-tags tags))))

(defn query-matches?
  "Whether `event` matches any item of `query`."
  [query event]
  (boolean (some #(item-matches? % event) query)))

(defn- selection
  "Per event (in sequence order), whether `query` selects it."
  [query events]
  (let [events (vec events)]
    (if (every? (comp nil? :latest) query)
      (mapv #(query-matches? query %) events)
      (reduce
       (fn [keep item]
         (if-let [n (:latest item)]
           (loop [i (dec (count events)) found 0 keep keep]
             (if (or (neg? i) (>= found n))
               keep
               (if (item-matches? item (events i))
                 (recur (dec i) (inc found) (assoc keep i true))
                 (recur (dec i) found keep))))
           (reduce (fn [keep i]
                     (if (and (not (keep i)) (item-matches? item (events i)))
                       (assoc keep i true)
                       keep))
                   keep (range (count events)))))
       (vec (repeat (count events) false))
       query))))

(defn select-matching
  "The events (in sequence order) `query` selects: every match of an item, or
  for an item with `:latest` only its last that many."
  [query events]
  (let [keep (selection query events)]
    (into [] (keep-indexed (fn [i e] (when (keep i) e))) events)))

(defn boundary
  "The consistency boundary: the highest sequence `query` selects, or nil."
  [query events]
  (let [selected (select-matching query events)]
    (when (seq selected) (apply max (map :sequence selected)))))

;; --- JSON forms -------------------------------------------------------------

(defn item->json
  "A query item as skilj stores it in `commands.consistency_query`."
  [{:keys [event-types tags latest snapshot]}]
  (cond-> {"event_types" (vec event-types)
           "tags" (mapv (fn [{:keys [key value]}] {"key" key "value" value}) tags)
           "latest" latest}
    snapshot (assoc "snapshot" snapshot)))

(defn tag->json [{:keys [key value]}] {"key" key "value" value})

(defn json->tag [m] {:key (get m "key") :value (get m "value")})

(defn mapping->json
  "A tag mapping as skilj stores it in `tag_mappings`."
  [{:keys [key field blind]}]
  (cond-> {"key" key "field" field} blind (assoc "blind" true)))

(defn json->mapping [m]
  (cond-> {:key (get m "key") :field (get m "field")}
    (get m "blind") (assoc :blind true)))
