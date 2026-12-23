(ns skilj.upcast
  "Reading old payloads in their current shape: skilj's `upcast_payload` and
  `UpcastStep` (docs/architecture.md §33).

  An event's `[:metadata :version]` is the schema version its type had when
  the payload was written. A reshaping change (a rename, a retype, a split)
  can't be registered as a revision of a type, since revisions are
  additive only, but application code can still read an old payload as the
  current shape: declare a chain of steps, each rewriting a payload into
  the shape of its `:to-version`, and run it where the events are read
  (decide, a projection's fold, a snapshot's fold).

    (def money-deposited-upcasts
      [{:to-version 2
        :transform (fn [{:keys [amount] :as p}]
                     (if (number? amount)
                       (-> p (dissoc :amount)
                           (assoc :amount_cents (Math/round (* 100.0 (double amount)))))
                       p))}])

    (skilj/upcast-payload (:payload event) (-> event :metadata :version)
                          money-deposited-upcasts)

  Nothing is stored or registered: the chain lives in application code, and
  the registered schema only describes the current shape. Like skilj, the
  chain is walked in the order given, not sorted.")

(defn upcast-payload
  "`payload` written at schema version `written-at-version`, with every step
  of `chain` whose `:to-version` is above that version applied, in the
  order given. A step is `{:to-version n :transform f}`, `f` taking the
  payload and returning it in version `n`'s shape. Payloads are the
  keyword-keyed maps events carry; `:payload-json` is never rewritten."
  [payload written-at-version chain]
  (reduce (fn [p {:keys [to-version transform]}]
            (if (< written-at-version to-version) (transform p) p))
          payload chain))

(defn upcast
  "`event` with its `:payload` upcast by `chain`, from the version in its
  `[:metadata :version]`."
  [event chain]
  (update event :payload upcast-payload (get-in event [:metadata :version]) chain))
