(ns skilj.context
  "Bounded contexts: the `bounded_contexts` row and the `bc_<name>` schema
  beside it, provisioned exactly as skilj (Rust) provisions one."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [skilj.db :as db]
            [skilj.upgrade :as upgrade]))

(defn provision-ddl
  "Every statement creating `name`'s schema, for a server of `major`."
  [name major]
  (str (str/replace (upgrade/ddl-template major) "@CONTEXT@" name)
       "\nINSERT INTO " (db/schema-ident name) ".sequence (next_value) VALUES (-1);"
       "\nINSERT INTO " (db/schema-ident name) ".registrations_generation (generation) VALUES (0)"
       " ON CONFLICT (id) DO NOTHING;\n"))

(defn find-context [connectable name]
  (db/query-one connectable ["SELECT name, status, created_at, generation::text AS generation
                              FROM bounded_contexts WHERE name = ?" name]))

(defn ensure-context!
  "The bounded context `name`, created (by the system, as skilj's own startup
  creates the contexts an application declares, or by the superadmin Role
  `creator-role-id`) when it doesn't exist. One that exists gets the patches
  skilj's `ensure_bounded_context_current` applies, once in this process:
  startup has upgraded every context it listed, so only one an older
  instance created since needs them (docs/architecture.md §200)."
  [ds name & [creator-role-id]]
  (when-not (db/valid-context-name? name)
    (throw (ex-info (str "invalid bounded context name " (pr-str name)
                         ": a lowercase letter, then lowercase letters, digits or _, at most 40")
                    {:skilj/error :invalid-bounded-context-name :name name})))
  (or (when-let [existing (find-context ds name)]
        (upgrade/ensure-current! ds existing)
        existing)
      (let [created (jdbc/with-transaction [tx ds]
                      (when (db/query-one tx ["INSERT INTO bounded_contexts
                                               (name, status, created_at, created_by_kind, created_by_role_id)
                                               VALUES (?, 'active', now(), ?, ?)
                                               ON CONFLICT (name) DO NOTHING RETURNING name"
                                              name (if creator-role-id "superadmin" "system") creator-role-id])
                        (db/execute! tx ["SET LOCAL check_function_bodies = false"])
                        (db/execute-script! tx (provision-ddl name (db/server-major tx)))
                        true))]
        (when created (db/notify-registration-changed! ds))
        (find-context ds name))))
