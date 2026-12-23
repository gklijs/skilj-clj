(ns skilj.scoping-tags
  "Keeping the scoping tags skilj stores beside pending command proposals
  and parked deliveries in step with their type's tag mappings: when a
  registration changes the plain (not blind) mappings, the tags are derived
  again with the bounded context's `extract_plain_tags` SQL function - what
  skilj's `upsert_event_type`/`upsert_command_type` do."
  (:require [skilj.db :as db]))

(defn- plain [mappings]
  (->> mappings (remove #(get % "blind")) (mapv (fn [m] [(get m "key") (get m "field")]))))

(defn needs-rederive?
  "skilj's test: the plain mappings changed, or the type is new (or was
  written meanwhile) and has any. Mappings are parsed JSON (string keys)."
  [previous new]
  (if (some? previous)
    (not= (plain previous) (plain new))
    (boolean (seq (plain new)))))

(defn- tables-present [tx context]
  (let [s (db/schema-ident context)]
    (db/query-one tx ["SELECT to_regclass(?) IS NOT NULL AS proposals, to_regclass(?) IS NOT NULL AS parked"
                      (str s ".command_proposal_tags") (str s ".parked_delivery_tags")])))

(defn rederive-event-type!
  "Derives the tags of parked external events of the event type again."
  [tx context name mappings-json]
  (when (:parked (tables-present tx context))
    (let [s (db/schema-ident context)]
      (db/execute! tx [(str "UPDATE " s ".parked_deliveries p"
                            " SET tags = " s ".extract_plain_tags(?::jsonb, (p.request_json->'payload')::text)"
                            " WHERE p.kind = 'external_event' AND jsonb_exists(p.request_json, 'payload')"
                            " AND EXISTS (SELECT 1 FROM " s ".access_tokens tok WHERE tok.id = p.access_token_id"
                            " AND tok.kind = 'external_event' AND tok.event_type_name = ?)"
                            " AND p.tags IS DISTINCT FROM " s ".extract_plain_tags(?::jsonb, (p.request_json->'payload')::text)")
                       mappings-json name mappings-json]))))

(defn rederive-command-type!
  "Derives the tags of pending proposals and parked deliveries of the command
  type again."
  [tx context name mappings-json]
  (let [{:keys [proposals parked]} (tables-present tx context)
        s (db/schema-ident context)]
    (when proposals
      (db/execute! tx [(str "UPDATE " s ".command_proposals SET tags = " s ".extract_plain_tags(?::jsonb, payload)"
                            " WHERE command_type_name = ?"
                            " AND tags IS DISTINCT FROM " s ".extract_plain_tags(?::jsonb, payload)")
                       mappings-json name mappings-json]))
    (when parked
      (let [derived (str "CASE WHEN p.kind IN ('cross_context_route', 'deadline') THEN "
                         s ".extract_plain_tags(?::jsonb, p.request_json::text) ELSE "
                         s ".extract_plain_tags(?::jsonb, (p.request_json->'payload')::text) END")]
        (db/execute! tx [(str "UPDATE " s ".parked_deliveries p SET tags = " derived
                              " WHERE ((p.kind IN ('cross_context_route', 'deadline')"
                              " AND p.target_bounded_context = ? AND p.target_command_type = ?)"
                              " OR (p.kind = 'command_trigger' AND jsonb_exists(p.request_json, 'payload')"
                              " AND EXISTS (SELECT 1 FROM " s ".access_tokens tok WHERE tok.id = p.access_token_id"
                              " AND tok.kind = 'command' AND tok.command_type_name = ?)))"
                              " AND p.tags IS DISTINCT FROM " derived)
                         mappings-json mappings-json context name name mappings-json mappings-json])))))
