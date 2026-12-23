(ns skilj.stances
  "Retraction and doubt (docs/architecture.md §235, §236): a decision may
  append an `EventRetracted` - an earlier event is no longer endorsed - or an
  `EventDoubted`/`DoubtLifted` - it is under investigation, or turned out
  fine. These are ordinary events of reserved types a bounded context
  registers (`:retractions`, `:doubts`); what the store adds is what a
  decider can't get wrong. Under the bounded context's lock each is checked
  against its target, a typed rejection when it doesn't hold, and given the
  target's tags plus its own `skilj_retracts`/`skilj_doubts` tag naming the
  position, and the target's type (and owner) in its payload - skilj's
  `resolve_stances`."
  (:require [clojure.string :as str]
            [skilj.db :as db]
            [skilj.json :as json]
            [skilj.query :as q]))

(def retracted-type "EventRetracted")
(def doubted-type "EventDoubted")
(def lifted-type "DoubtLifted")
(def stance-types #{retracted-type doubted-type lifted-type})

(def reserved-schemas
  "The schema text skilj registers each reserved type under."
  (delay (json/read-str (slurp (clojure.java.io/resource "skilj/reserved_event_types.json") :encoding "UTF-8"))))

(defn declarations
  "The event type declarations a bounded context definition's `:retractions`
  (true, or the owner tag key - skilj's `retractions()` and
  `retractions_owned_by`) and `:doubts` add, as skilj registers them."
  [{:keys [retractions doubts]}]
  (let [declare (fn [type-name owner]
                  (cond-> {:name type-name :schema (get @reserved-schemas type-name) :event-read-allowed true}
                    (string? owner) (assoc :owner-tag-key owner :tag-mappings [{:key owner :field "owner"}])))]
    (cond-> []
      retractions (conj (declare retracted-type retractions))
      doubts (conj (declare doubted-type doubts) (declare lifted-type doubts)))))

(def ^:private grounds ["wrong_data_submitted" "processed_wrongly" "reinterpretation"])

;; --- what a decision appends ----------------------------------------------------------

(defn retract
  "An `EventRetracted` of the event at `position`, on `ground`
  (`:wrong-data-submitted`, `:processed-wrongly` or `:reinterpretation`)."
  [position ground reason]
  {:event-type retracted-type
   :payload {"position" position "ground" (str/replace (name ground) "-" "_") "reason" reason}})

(defn doubt
  "An `EventDoubted` of the event at `position`."
  [position reason]
  {:event-type doubted-type :payload {"position" position "reason" reason}})

(defn lift-doubt
  "A `DoubtLifted` of the event at `position`."
  [position reason]
  {:event-type lifted-type :payload {"position" position "reason" reason}})

(defn requiring-target-tags
  "The stance, requiring its target to carry one of the command's own values
  of each tag key - what the decision assumed about it."
  [stance keys]
  (if (stance-types (:event-type stance))
    (update stance :payload
            (fn [p] (let [known (vec (get p "target_tags" []))]
                      (assoc p "target_tags" (into known (remove (set known)) (distinct keys))))))
    stance))

;; --- reading a stance -------------------------------------------------------------------

(defn- describe [v]
  (cond (string? v) (str "string " (json/write-ordered v))
        (boolean? v) (str "boolean `" v "`")
        (integer? v) (str "integer `" v "`")
        (number? v) (str "floating point `" v "`")
        (map? v) "map"
        (sequential? v) "sequence"
        :else "null"))

(defn- read-stance
  "The stance's payload as skilj's `RetractionPayload`/`DoubtPayload`
  reads it, or `{:error serde's message}`."
  [retraction? payload]
  (let [struct-name (if retraction? "RetractionPayload" "DoubtPayload")
        fields (if retraction? ["position" "ground" "reason"] ["position" "reason"])
        optional (if retraction? ["retracted_event_type" "owner"] ["doubted_event_type" "owner"])]
    (if-not (map? payload)
      {:error (str "invalid type: " (describe payload) ", expected struct " struct-name)}
      (or (some (fn [[k v]]
                  (cond
                    (= "position" k) (when-not (and (integer? v) (<= Long/MIN_VALUE v Long/MAX_VALUE))
                                       {:error (str "invalid type: " (describe v) ", expected i64")})
                    (= "ground" k) (if (string? v)
                                     (when-not (some #{v} grounds)
                                       {:error (str "unknown variant `" v "`, expected one of "
                                                    (str/join ", " (map #(str "`" % "`") grounds)))})
                                     {:error (str "invalid type: " (describe v) ", expected enum RetractionGround")})
                    (= "reason" k) (when-not (string? v) {:error (str "invalid type: " (describe v) ", expected a string")})
                    (some #{k} optional) (when-not (or (nil? v) (string? v))
                                           {:error (str "invalid type: " (describe v) ", expected a string")})))
                (filter #(some #{(key %)} (concat fields optional)) (sort-by key payload)))
          (some (fn [k] (when-not (contains? payload k) {:error (str "missing field `" k "`")})) fields)
          {:stance (select-keys payload fields)}))))

(defn- required-tags [payload]
  (let [v (get payload "target_tags")]
    (cond
      (nil? v) {:keys []}
      (and (sequential? v) (every? string? v)) {:keys (vec v)}
      (sequential? v) {:error (str "invalid type: " (describe (first (remove string? v))) ", expected a string")}
      :else {:error (str "invalid type: " (describe v) ", expected a sequence")})))

;; --- resolving them --------------------------------------------------------------------

(defn- latest-doubt-open? [connectable s position]
  (= doubted-type (:event_type_name (db/query-one connectable [(str "SELECT event_type_name FROM " s ".event_tags"
                                                                    " WHERE tag_key = 'skilj_doubts' AND tag_value = ?"
                                                                    " ORDER BY sequence DESC LIMIT 1") (str position)]))))

(defn- retracted? [connectable s position]
  (some? (db/query-one connectable [(str "SELECT 1 FROM " s ".event_tags WHERE tag_key = 'skilj_retracts'"
                                         " AND tag_value = ? AND event_type_name = 'EventRetracted'") (str position)])))

(defn resolve-stances
  "Checks the decision's stance events (`specs`, their payloads as parsed
  JSON) against their targets. `owner-tag-key` is the command type's,
  `command-tags` its consistency tags, `stance-owners` the owner tag key of
  each stance type the context registers (a stance type it doesn't register
  is an ordinary event). Returns `{:rejected {:kind :reason}}` or `{:specs
  specs}`, each stance with its payload completed and its `:tags`."
  [connectable context owner-tag-key command-tags specs stance-owners]
  (let [s (db/schema-ident context)]
    (loop [[[i spec] & more] (map-indexed vector specs) out [] retracted-here #{} doubts-here {}]
      (if (nil? spec)
        {:specs out}
        (let [type-name (:event-type spec)]
          (if-not (and (stance-types type-name) (contains? stance-owners type-name))
            (recur more (conj out spec) retracted-here doubts-here)
            (let [retraction? (= retracted-type type-name)
                  what (if retraction? "retraction" "doubt")
                  refuse (fn [kind reason] {:rejected {:kind kind :reason reason}})
                  payload (json/read-str (json/write-str (:payload spec)))
                  {:keys [stance error]} (read-stance retraction? payload)]
              (if error
                (refuse (str "invalid_" what) (str "not a " what ": " error))
                (let [position (get stance "position")
                      target (db/query-one connectable [(str "SELECT event_type_name, tags::text AS tags FROM " s
                                                             ".events WHERE sequence = ?") position])
                      target-tags (when target (mapv q/json->tag (json/read-str (:tags target))))
                      target-type (:event_type_name target)
                      has-tag? (fn [t] (some #(= t %) target-tags))
                      required (required-tags payload)]
                  (cond
                    (nil? target)
                    (if retraction?
                      (refuse "retraction_target_not_found" (str "no event at position " position " to retract"))
                      (refuse "doubt_target_not_found" (str "no event at position " position " to doubt")))

                    (and retraction? (= retracted-type target-type))
                    (refuse "retraction_of_retraction"
                            (str "position " position " is a retraction; record the event again instead of retracting the retraction"))

                    (and retraction? (#{doubted-type lifted-type} target-type))
                    (refuse "retraction_of_doubt" (str "position " position " is a doubt; lift it instead of retracting it"))

                    (and (not retraction?) (stance-types target-type))
                    (refuse "doubt_of_stance" (str "position " position " says something about another event; it can't be doubted"))

                    (and owner-tag-key (not-any? has-tag? (filter #(= owner-tag-key (:key %)) command-tags)))
                    (refuse (str what "_target_out_of_scope")
                            (str "the event at position " position " belongs to another " owner-tag-key))

                    (:error required)
                    (refuse (str "invalid_" what) (str "not a " what ": " (:error required)))

                    :else
                    (or (some (fn [k]
                                (let [own (filter #(= k (:key %)) command-tags)]
                                  (cond
                                    (empty? own) (refuse (str "invalid_" what)
                                                         (str "the " what " requires a " k " tag the command doesn't have"))
                                    (not-any? has-tag? own) (refuse (str what "_target_mismatch")
                                                                    (str "the event at position " position
                                                                         " has another " k " than the command")))))
                              (:keys required))
                        (if (or (contains? retracted-here position) (retracted? connectable s position))
                          (if retraction?
                            (refuse "already_retracted" (str "the event at position " position " is already retracted"))
                            (refuse "doubt_target_retracted"
                                    (str "the event at position " position " is retracted, which ended any doubt")))
                          (let [owner (when-let [k (get stance-owners type-name)]
                                        (some #(when (= k (:key %)) (:value %)) target-tags))
                                completed (cond-> (assoc stance (if retraction? "retracted_event_type" "doubted_event_type")
                                                         target-type)
                                            owner (assoc "owner" owner))
                                stance-tags (conj (vec target-tags)
                                                  {:key (if retraction? "skilj_retracts" "skilj_doubts") :value (str position)})
                                spec (assoc spec :payload completed :tags stance-tags)]
                            (if retraction?
                              (recur more (conj out spec) (conj retracted-here position) doubts-here)
                              (let [open (if (contains? doubts-here position)
                                           (get doubts-here position)
                                           (latest-doubt-open? connectable s position))
                                    opening (= doubted-type type-name)]
                                (cond
                                  (and opening open)
                                  (refuse "already_doubted" (str "the event at position " position " is already in doubt"))
                                  (and (not opening) (not open))
                                  (refuse "no_open_doubt" (str "the event at position " position " isn't in doubt"))
                                  :else (recur more (conj out spec) retracted-here (assoc doubts-here position opening))))))))))))))))))

(defn stance-owners
  "The stance types the bounded context registers, with their owner tag
  keys: `{type-name owner-or-nil}`."
  [connectable context]
  (into {} (map (juxt :name :owner_tag_key))
        (db/query connectable [(str "SELECT name, owner_tag_key FROM " (db/schema-ident context)
                                    ".event_types WHERE name = ANY(?::text[])")
                               (into-array String stance-types)])))
