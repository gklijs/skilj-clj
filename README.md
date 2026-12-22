# skilj-clj

A Clojure version of [skilj](https://github.com/gklijs/SkilJ): event sourcing with
**Dynamic Consistency Boundaries** on Postgres, in **the same database layout** as the Rust
library. A Clojure service and a Rust service can run against one database, in the same
bounded context or in different ones, and an application can move from one to the other
without migrating any data.

```clojure
(require '[skilj.core :as skilj])

(def app
  (skilj/start! {:database-url "postgres://postgres:postgres@localhost:5432/wallet"
                 :client-id "wallet-service"
                 :contexts {"wallet" wallet/context}}))

(skilj/submit! app "wallet" "Withdraw" {:wallet_id "w1" :amount 30})
;; => {:outcome :accepted, :command {...}, :events [{:sequence 1, :event-type "Withdrawn", ...}]}
;;    or {:outcome :rejected, :kind "insufficient_funds", :reason "...", :matching-events [...]}
```

## The specification

`specs/skilj.allium` is the specification of both implementations. It lives in skilj, and
this copy is kept identical to it: `scripts/check-spec-in-sync.sh <skilj checkout>` fails
when it isn't. Its wording is language-neutral, and its number rule makes Rust and Clojure
derive the same tags. [`specs/STATUS.md`](specs/STATUS.md) lists the rules and surfaces
skilj-clj doesn't have yet. A skilj-clj release is checked for compliance with the
skilj release of the same number before it ships. Check the spec with
`scripts/check-spec.sh` (needs `allium`, `cargo install allium-cli`).

## What's shared with skilj (Rust)

The database is the contract, and this port writes it the way skilj does:

| | |
|---|---|
| Global schema | skilj's migration files, verbatim, recorded in `_sqlx_migrations` with sqlx's SHA-384 checksums under sqlx's advisory lock, plus the `skilj_schema_compatibility` row (level 2). Either side may migrate a database first. |
| Bounded context schema | `bc_<name>`, provisioned from DDL captured with `pg_dump` from a schema skilj provisioned (one variant for PostgreSQL 15–18, one for 19+). A context created by Clojure is byte for byte the schema Rust creates. |
| Events and commands | Same rows: payload JSON compact with sorted keys and numbers written as skilj writes them (see the spec's derive_tags number rule), 32-hex ids, `causation_id` = the command's id, `consistency_tags`, `consistency_boundary`, `consistency_query`, gapless sequences allocated under the `sequence` row lock. Tags are indexed by skilj's own trigger. |
| Consistency | Same tag derivation, including the text a number becomes (checked against 600 recorded serde_json outputs), query items (`event_types`, `tags`, `latest`) and boundary, ported from `payload_json`/`event_store`. An optimistic read and decide, then the lock, a re-check for conflicting events and, if any, a new decision. |
| Idempotency keys | `idempotency_keys`, per command type and client, as skilj does. |
| Projections | `projections` / `projection_state` rows with `as_of_sequence` and `caught_up_to`. A sync projection is folded in the writing transaction, as skilj requires. |
| Registrations | `event_types` / `command_types` / `projections`, upserted idempotently, with `registered_by_version` respected. |
| Access tokens | `access_tokens` and `access_token_index`, with the secret stored as skilj hashes it, so a token minted on either side authenticates on the other, and a revocation on either side holds on both. |
| Notifications | `skilj_events` after each commit and `skilj_registration_changed` after registration changes, so Rust instances' subscriptions and schemas see Clojure's writes, and the other way round. |

Checked against the Rust demo server (`scripts/interop-with-rust.sh`): Clojure creates a
database and writes, Rust starts on it and continues the same history, then Clojure picks up
Rust's events. That runs on PostgreSQL 17 and 19.

## Defining a bounded context

A bounded context is plain data. `examples/wallet/core.clj` is skilj's Rust project template
wallet, ported:

```clojure
(def context
  {:event-types
   [{:name "Deposited" :schema deposited-schema :tag-mappings [{:key "wallet" :field "wallet_id"}]}
    {:name "Withdrawn" :schema withdrawn-schema :tag-mappings [{:key "wallet" :field "wallet_id"}]}]

   :command-types
   [{:name "Withdraw"
     :schema withdraw-schema                       ; JSON Schema, a map or JSON text
     :tag-mappings [{:key "wallet" :field "wallet_id"}]
     ;; decide gets the payload (keyword keys), the events its consistency query
     ;; selects, and a context map with :now (the instant the command is stamped
     ;; with), :bounded-context and :command-type; it returns (accept ...) or
     ;; (reject kind reason)
     :decide (fn [{:keys [wallet_id amount]} events _ctx]
               (let [balance (balance-of events)]
                 (if (> amount balance)
                   (skilj/reject "insufficient_funds" (str "balance is " balance))
                   (skilj/accept (skilj/event "Withdrawn" {:wallet_id wallet_id :amount amount})))))}]

   :projections
   [{:name "Balance"
     :sync true                                    ; folded in the writing transaction
     :schema balance-schema
     :consumes #{"Deposited" "Withdrawn"}
     :initial {:balance 0}
     :keys (fn [event] [(-> event :payload :wallet_id)])   ; one instance per wallet
     :project (fn [state {:keys [event-type payload]}]
                (case event-type
                  "Deposited" (update state :balance + (:amount payload))
                  "Withdrawn" (update state :balance - (:amount payload))))}]})
```

**Consistency.** Without a `:consistency-query`, a command reads, and conflicts with, every
event carrying any of its tags. To read less, declare query items, as in skilj:

```clojure
;; only the latest CourseOpened for this course, plus every event of this student
:consistency-query [{:event-types ["CourseOpened"]
                     :tag-mappings [{:key "course" :field "course_id"}] :latest 1}
                    {:event-types [] :tag-mappings [{:key "student" :field "student_id"}]}]

;; decide needs no history, and nothing conflicts with the command
:consistency-query [(skilj/nothing)]
```

A tag mapping's `:field` may be dotted (`customer.id`, one level), and an array field gives one
tag per distinct element, as in skilj.

**Changing definitions.** A type's or projection's schema may only change backwards
compatibly, as in skilj: a field stays, keeps its `type`, may only become optional, and a new
one is optional. Tag mapping keys are additive-only. A type's schema version counts its schema
changes. A projection change that its content can follow is applied at once: turning async, or
consuming a type that has no events yet. Any other change is staged as a rebuild, and the
live projection keeps its definition and content until you start the rebuild:

```clojure
(skilj/projection-rebuilds app "wallet" "Balance")    ; => {:pending {...} :building nil}
(skilj/rebuild-projection! app "wallet" "Balance")    ; replays the stream in the background,
                                                     ; then becomes the live projection
(skilj/discard-projection-rebuild! app "wallet" "Balance")   ; or keep what's live
```

While a rebuild is staged or building, or while an instance declares a schema other than
the live one, that instance's live fold of the projection pauses. An async projection stops
catching up. Any write to the context fails with `:live-fold-paused` while one of its sync
projections is paused. Declare `:live-fold-compatible true` on the projection to keep
folding the live projection anyway. That asserts the new fold keeps the live schema and its
meaning.

**Partitions.** An async projection can be split so several instances catch it up in
parallel: declare `:partition-count 4`, for example. Each instance key (what `:keys` returns)
goes to one partition by hash, and each partition is folded by whichever instance wins its
advisory lock that tick. The hash, the lock keys and the progress rows are skilj's
(`PARTITION_COUNT`), so Rust and Clojure instances share the partitions. The count isn't
registered, so changing it needs no rebuild. Sync projections and rebuilds ignore it.

**Events from adapters.** An event type can also take events that aren't decided by a
command. An adapter in front of a message broker submits external events, and a trusted
service creates events directly. The type declares which kinds it takes, and each adapter
holds an access token for that type:

```clojure
{:name "Reading" :schema reading-schema :tag-mappings [{:key "sensor" :field "sensor_id"}]
 :external-creation-allowed true          ; and/or :direct-creation-allowed true
 :owner-tag-key "sensor"}

(def token (skilj/create-external-event-token! app "sensors" "Reading"))   ; :scope "s1" confines it to one owner
(skilj/submit-external-event! app (:credential token)
  {:payload {:sensor_id "s1" :value 21.5}
   :source-content raw-message               ; the message as the source sent it
   :source-context "readings:0:1042"         ; optional provenance
   :dedupe {:partition-key "readings:0" :sequence 1042}})   ; or :idempotency-key "msg-id"
;; => {:outcome :created :event {...}}, or {:outcome :redelivered ...} for a message seen before
```

`:dedupe` keeps one watermark per token and partition. It fits a source that replays a partition
in order (Kafka and its kin), and it drops any message at or below the watermark.
`:idempotency-key` records each message, which fits a source that redelivers out of order (NATS,
AMQP). Both use skilj's tables, so Rust and Clojure instances recognise each other's messages.
`submit-external-events!` takes up to 100 at once, each answered as if sent alone;
`create-direct-event!` takes a `:payload` and optional correlation and causation ids. The
events carry the token's id as their client id.

**Scheduled events.** An event type can fire on a schedule, as skilj's system-triggered event
types do. The background worker writes one event per occurrence, with origin
`system_triggered` and client `"system"`:

```clojure
{:name "DayStarted" :schema day-started-schema
 :schedule "0 0 3 * * *"                     ; sec min hour day-of-month month day-of-week [year], UTC
 :missed-occurrence-policy :skip             ; or :fire-once or :replay-backlog; there's no default
 :scheduled-payload (fn [{:keys [occurrence-at]}] {:day (str (.toLocalDate (.atZone occurrence-at java.time.ZoneOffset/UTC)))})}
```

The schedule is in the cron dialect skilj uses (the `jiff-cron` crate's): 6 or 7 fields, with
days of the week running from 1 (Sunday) to 7. Day of month and day of week may be `?`, and
both must match. `@daily` and the other shorthands work too. `skilj.cron` parses and evaluates
it exactly as Rust does, which is checked against 2000 recorded `jiff-cron` results. How far
a schedule has fired is the type's `schedule_position`, shared through the database. An
occurrence fires once however many instances run, Rust or Clojure. Enabling a schedule
(registering a new scheduled type included) sets the position to now. The policy says what
happens to occurrences missed while nothing ran:
- `:replay-backlog` fires them all, in order.
- `:fire-once` fires only the last one.
- `:skip` fires none and resumes at the next occurrence.

A type declared without `:schedule` has scheduling switched off, as in skilj.
`(skilj/run-scheduler! app)` raises what's due without waiting for the worker.

## API

| | |
|---|---|
| `(skilj/start! config)` | Connects, migrates, creates and registers the contexts, starts the background worker. Config: `:database-url` (a `postgres://` or `jdbc:` URL) or `:datasource`, `:contexts`, `:client-id`, `:application-version`, `:background?`, `:poll-interval-ms`, `:scheduler-interval-ms`, `:max-items-per-batch`. |
| `(skilj/stop! app)` | Stops the worker and closes the pool. |
| `(skilj/submit! app ctx command payload opts?)` | `opts`: `:idempotency-key`, `:correlation-id`, `:causation-id`, `:client-id`. Returns `:accepted`, `:rejected` or `:deduplicated`. Throws `ex-info` with `:skilj/error` for what isn't a decision (invalid payload, unregistered type, ...). |
| `(skilj/dry-run app ctx command payload)` | What decide would say right now, writing nothing: `{:accepted true :events [..]}` or `{:accepted false :kind .. :reason ..}`, with the `:matching-events`. |
| `(skilj/submit-batch! app ctx items)` | Submits `{:command-type :payload ...}` items in order, each answered as if sent alone; a refused one is `{:outcome :failed :error ..}` and the rest still run. Not a transaction. |
| `(skilj/trigger! app credential payload opts?)` | Submits a command through a command token: the token names the type and is the client. `trigger-batch!` (`{:stop-at-first-failure true}`) and `dry-run-trigger` (only the decision) go with it. |
| `(skilj/events app ctx {:after :limit :types})` | Events in sequence order. |
| `(skilj/matching-events app ctx query)` | The events a query selects, e.g. `[{:event-types [] :tags [{:key "wallet" :value "w1"}]}]`. |
| `(skilj/projection app ctx name key?)` | `{:state .. :as-of-sequence ..}` of one instance (`key` is `""` for an unkeyed projection). |
| `(skilj/subscribe! app ctx handler {:from :beginning\|:latest\|n})` | Calls `handler` for each event, in order, written by any instance. Returns an unsubscribe function. |
| `(skilj/catch-up! app)` | Catches up async projections and building rebuilds now, and promotes caught-up rebuilds. |
| `(skilj/run-scheduler! app now?)` | Fires what's due for the scheduled event types now (or at the instant `now`). Returns the events written. |
| `(skilj/create-external-event-token! app ctx event-type opts?)` | Mints a token for submitting external events of one type. `create-direct-creation-token!`, `create-command-token!` and `create-event-read-token!` (`:start-from` `:beginning`/`:latest`/`:at-sequence`/`:at-time`) mint the other kinds. `opts`: `:scope`. Returns the token with its `:credential` (`<id>.<secret>`), shown only this once. |
| `(skilj/submit-external-event! app credential item)` | Creates an event through an external event token; `:created` or `:redelivered`. `submit-external-events!` takes a batch (`{:stop-at-first-failure true}`), `create-direct-event!` uses a direct creation token. |
| `(skilj/revoke-token! app id)`, `(skilj/token app id)`, `(skilj/tokens app ctx)` | Revokes a token; reads one or all of a context's, without secrets. |
| `(skilj/projection-rebuilds app ctx name)` | `{:pending .. :building ..}`: the projection's staged and running rebuilds. |
| `(skilj/rebuild-projection! app ctx name)` | Starts the pending rebuild (`:no-projection-rebuild-staged` if there is none). |
| `(skilj/discard-projection-rebuild! app ctx name)` | Drops the pending rebuild. |

Events handed to application code look like:
`{:sequence 3 :event-type "Deposited" :payload {:wallet_id "w1" :amount 5} :tags [{:key "wallet" :value "w1"}] :metadata {:client-id .. :created-at #inst .. :correlation-id .. :causation-id ..} :origin {:kind "command_triggered" :command-id 4} :bounded-context "wallet"}`.

## Running Rust and Clojure side by side

- **Declare a shared projection in both, with the same fold, keys and initial state.** A sync
  projection must be folded in every transaction that writes an event it consumes. skilj
  refuses such a write from an instance that doesn't declare the projection, and so does this
  port (`:sync-projection-not-declared`). Committing it would leave the projection missing
  the event for good.
- **Give a type the same definition on both sides.** Registration is an upsert, and both
  sides compare schemas as text. Where the two schemas differ compatibly, the instance
  with the older one keeps the newer registration. That's fine during a rolling deploy, but
  every restart logs a warning. For a projection, a different text is a schema change and
  stages a rebuild. The wallet example uses schemars' exact schema text, so it and the
  Rust template agree. A type that only one side writes needs to be declared only there: the
  other side can still read its events.
- **Leave what this port can't honour to Rust.** It refuses to write commands or events of a
  type registered with sensitive (encrypted), private or blob fields or blind tags, and won't
  overwrite such a registration.
- **Rebuilds use the same tables on both sides.** Either side can start a rebuild the
  other staged. While it builds, every instance that declares the projection folds it
  forward, and whichever one sees it caught up promotes it.
- A context provisioned by an older skilj is refused (`:outdated-bounded-context`) until a
  current skilj has started against it once and patched it.

## Not ported (yet)

The Rust library is much larger than this port. Not here: GraphQL, REST and MCP endpoints;
roles and grants (access tokens are here, minted in process as an unscoped admin); encryption of sensitive fields and subject erasure; blind
tags; private fields; blobs; snapshots; retractions and doubts; deadlines;
command approval; cross-context routes; upcasting;
parked deliveries; broker bridges. The tables for all of these exist,
since the schema is skilj's, and Rust instances keep using them.

## Building and testing

Use either the Clojure CLI (`deps.edn`) or Maven (`pom.xml`, kept in step with `deps.edn`).

```sh
# unit tests always run; database tests need a user that may create databases
export SKILJ_TEST_DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres
clojure -M:test        # or: mvn test

# the wallet example
SKILJ_DATABASE_URL=postgres://postgres:postgres@localhost:5432/wallet clojure -M:example

# both ways against the Rust demo server (needs a skilj checkout with it built)
scripts/interop-with-rust.sh ~/projects/skilj $SKILJ_TEST_DATABASE_URL
```

When skilj's bounded-context shape changes, regenerate the DDL templates from a context a
current skilj provisioned, on PostgreSQL 15–18 and on 19:
`scripts/capture-bounded-context-ddl.sh <url-pg17> <url-pg19>`. The global migrations in
`resources/skilj/migrations` must stay byte-identical copies of skilj-core's. New ones are
added to `skilj.migrate/migration-files`.

## License

MIT OR Apache-2.0, as skilj.
