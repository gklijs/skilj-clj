(ns skilj.refusals
  "What `start!` refuses about its configuration before it connects: every
  refusal, in skilj's order (skilj's `SkiljBuilder::refusals`,
  docs/architecture.md §259). `start!` throws the first; `skilj.doctor`
  reports each.

  A refusal is `{:code :message :bounded-context :kind :name :fields}`:
  `:code` as skilj-clj spells codes (`:invalid-consistency-query`), and
  `:kind` one of skilj's \"event_type\", \"command_type\", \"projection\",
  \"snapshot\" or \"blind_tag\" when it is about one declaration."
  (:require [skilj.agent :as agent]
            [skilj.agent-tools :as agent-tools]
            [skilj.blind :as blind]
            [skilj.graphql.federation :as federation]
            [skilj.master-keys :as master-keys]
            [skilj.snapshots :as snapshots]
            [skilj.stances :as stances]))

(defn- of-exception
  "The refusal an ex-info a checking function threw stands for."
  [e & {:as place}]
  (merge {:code (:skilj/error (ex-data e)) :message (ex-message e) :fields []} place))

(defn- caught
  "The refusal `f` throws, or nothing."
  [f & place]
  (try (f) nil (catch clojure.lang.ExceptionInfo e [(apply of-exception e place)])))

(defn retraction-refusals
  "skilj's `event_retraction_refusals`: an event type scoped by an owner tag
  next to unowned retractions or doubts, which would carry its tags to
  every scoped reader (§235, §236)."
  [contexts]
  (for [[bc {:keys [event-types retractions doubts]}] (sort-by key contexts)
        {:keys [name owner-tag-key]} (sort-by :name event-types)
        :when owner-tag-key
        r [(when (true? retractions)
             {:code :retraction-conflict :bounded-context bc :kind "event_type" :name stances/retracted-type :fields []
              :message (str "bounded context " bc ": event type " name " is scoped by an owner tag, so its"
                            " retractions must be too; use retractions_owned_by instead of retractions"
                            " (:retractions \"<owner tag key>\")")})
           (when (true? doubts)
             {:code :retraction-conflict :bounded-context bc :kind "event_type" :name stances/doubted-type :fields []
              :message (str "bounded context " bc ": event type " name " is scoped by an owner tag, so its"
                            " doubts must be too; use doubts_owned_by instead of doubts (:doubts \"<owner tag key>\")")})]
        :when r]
    r))

(defn agent-tool-refusals
  "skilj's `agent_tool_refusals`: each command type marked `:agent-callable`
  that can't be an agent tool."
  [contexts]
  (for [[bc {:keys [command-types]}] (sort-by key contexts)
        {:keys [name] :as command-type} (sort-by :name command-types)
        :when (:agent-callable command-type)
        r (caught #(agent-tools/marked-commands {bc {:command-types [command-type]}})
                  :bounded-context bc :kind "command_type" :name name)]
    r))

(defn- duplicate-refusals
  "Two different declarations under one name in a bounded context: skilj's
  `duplicate_registration`, which skilj-clj refuses at start, since nothing
  says which of the two is meant. The same declaration twice is fine."
  [contexts]
  (for [[bc definition] (sort-by key contexts)
        [kind k label] [[:event-types "event_type" "event type"] [:command-types "command_type" "command type"]
                        [:projections "projection" "projection"] [:blind-tags "blind_tag" "blind tag"]]
        :let [key-of (if (= :blind-tags kind) :tag-key :name)]
        [n declared] (sort-by key (group-by key-of (get definition kind)))
        :when (and (string? n) (< 1 (count (distinct declared))))]
    {:code :duplicate-registration :bounded-context bc :kind k :name n :fields []
     :message (str label " " n " in bounded context " bc " is declared " (count declared)
                   " times, differently; start! refuses it, since nothing says which is meant")}))

(defn all
  "Every refusal of `config`, `start!`'s argument, in skilj's order."
  [{:keys [contexts blind-index-key previous-blind-index-keys key-provider identity-provider] :as config}]
  (vec
   (concat
    (duplicate-refusals contexts)
    (snapshots/config-refusals contexts)
    (retraction-refusals contexts)
    (some-> (blind/previous-keys-refusal (some? blind-index-key) (seq previous-blind-index-keys)) vector)
    (caught #(master-keys/rotation-config (:master-key-rotation config)))
    (when (and (:legacy-encryption-master-key config) (nil? key-provider))
      [{:code :invalid-master-key-configuration :fields []
        :message (str "legacy_encryption_master_key is configured without a key_provider to rewrap its data keys"
                      " with")}])
    (blind/config-refusals contexts (some? blind-index-key))
    (agent-tool-refusals contexts)
    (agent/endpoint-refusals (:agent-endpoint config) identity-provider)
    (caught #(federation/options (:graphql-federation config)))
    (when-not (contains? #{nil :apply :refuse} (:schema-changes config))
      [{:code :invalid-config :fields []
        :message (str ":schema-changes is :apply (the default) or :refuse, not " (pr-str (:schema-changes config)))}]))))

(defn ->ex-info
  "The ex-info `start!` throws for `refusal`."
  [{:keys [code message bounded-context name fields]}]
  (ex-info message (cond-> {:skilj/error code}
                     bounded-context (assoc :bounded-context bounded-context)
                     name (assoc :name name)
                     (seq fields) (assoc :fields fields))))

(defn check!
  "Throws the first refusal of `config`."
  [config]
  (when-let [r (first (all config))]
    (throw (->ex-info r))))
