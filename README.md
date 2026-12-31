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
| Bounded context schema | `bc_<name>`, provisioned from DDL captured with `pg_dump` from a schema skilj provisioned (one variant for PostgreSQL 15–18, one for 19+). A context created by Clojure is byte for byte the schema Rust creates. One an older skilj created, back to v0.0.1, is upgraded at startup with skilj's own patches (see "Upgrading a database"). |
| Events and commands | Same rows: payload JSON compact with sorted keys and numbers written as skilj writes them (see the spec's derive_tags number rule), 32-hex ids, `causation_id` = the command's id, `consistency_tags`, `consistency_boundary`, `consistency_query`, gapless sequences allocated under the `sequence` row lock. Tags are indexed by skilj's own trigger. |
| Consistency | Same tag derivation, including the text a number becomes (checked against 600 recorded serde_json outputs), query items (`event_types`, `tags`, `latest`) and boundary, ported from `payload_json`/`event_store`. An optimistic read and decide, then the lock, a re-check for conflicting events and, if any, a new decision. |
| Idempotency keys | `idempotency_keys`, per command type and client, as skilj does. |
| Projections | `projections` / `projection_state` rows with `as_of_sequence` and `caught_up_to`. A sync projection is folded in the writing transaction, as skilj requires. |
| Registrations | `event_types` / `command_types` / `projections`, upserted idempotently, with `registered_by_version` respected. |
| Access tokens | `access_tokens` and `access_token_index`, with the secret stored as skilj hashes it, so a token minted on either side authenticates on the other, and a revocation on either side holds on both. |
| Notifications | `skilj_events` after each commit and `skilj_registration_changed` after registration changes, so Rust instances' subscriptions and schemas see Clojure's writes, and the other way round. |
| Local mode | The data directory, its password file and lock file, and the PostgreSQL releases in `~/.theseus/postgresql`, so either side starts local data the other created, and they take turns on it (see "Local mode"). |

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
tag per distinct element, as in skilj. `start!` refuses a query that skilj's `build()` refuses:
an event type the context doesn't declare, a tag mapping that isn't one of the command type's,
`(skilj/nothing)` next to other items or with `:latest`, or `:latest 0`.

**Snapshots.** A command over a long history can read a summary of it instead: a snapshot,
kept per value of one tag key and folded from every event carrying that value, whatever its
type. Declare it on the context and read it through a snapshot item:

```clojure
(def account-balance
  {:name "AccountBalance" :tag-key "account" :version 1 :initial {:balance 0}
   :fold (fn [state {:keys [event-type payload]}]
           (case event-type
             "Deposited" (update state :balance + (:amount payload))
             "Withdrawn" (update state :balance - (:amount payload))
             state))})

{:snapshots [account-balance]
 :command-types
 [{:name "Withdraw" :schema .. :tag-mappings [{:key "account" :field "account_id"}]
   :consistency-query [(skilj/snapshot-item account-balance "account_id")]
   :decide (fn [{:keys [account_id amount] :as p} _events ctx]
             (let [{:keys [balance]} (skilj/snapshot-state ctx "AccountBalance" account_id)] ..))}]}
```

decide gets the state with every event carrying the value folded in, up to its read and, on a
conflict, up to the lock. The worker folds the rows in the background (`snapshot_progress`), so
a command only folds what came after its row. Bump `:version` whenever the fold or the state
changes: a row of another version is ignored and refolded from the value's history. An event
carrying several values, a transfer between two accounts, is folded into each of them; give
`:fold-for (fn [state tag-value event] ..)` to tell them apart. A list field in a snapshot item
reads one state per value. Folds see stored payloads, with sensitive fields still encrypted. A
retraction and what it retracts are passed over, and a state holding an event retracted since
is refolded. `:owner-tag-key` names the owner dimension `inspectSnapshot` scopes by, and
`:partition-count` splits the catch-up as a projection's does.

**Slow commands.** As skilj does (docs/architecture.md §203), a command whose read before the
lock takes over 250 ms, or whose decide takes over 10 ms, is logged with what to narrow. A
decide again under the lock after a conflict counts too, since every other writer to the
bounded context waits for it. Each command type warns at most once a minute per kind, then says
how many slow ones it skipped. `start!`'s `:slow-command-read-warning` and
`:slow-command-decide-warning` (`java.time.Duration`s, `nil` never warns) set the thresholds.

**Changing definitions.** A type's or projection's schema may only change backwards
compatibly, as in skilj: a field stays, keeps its `type`, may only become optional, and a new
one is optional. Tag mapping keys are additive-only. A type's schema version counts its schema
changes. `start!` checks a declaration as skilj's startup does and refuses it with skilj's code
and message for the first problem (`skilj.doctor` lists them all). A restart never removes a
protection: a stored sensitive or private field the declaration has nothing for at that path,
and a stored owner tag key it doesn't name, are kept, so an older instance restarting after a
newer one can't store a field in plaintext that the newer one encrypts. An archived bounded
context refuses the start, and a projection consuming an event type nothing registers is
skipped with a warning, as in skilj. A projection change that its content can follow is applied at once: turning async, or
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

**Approval.** A command type can require approval, as skilj's `requires_approval()` does: a
submission becomes a pending proposal, which an admin approves or rejects over GraphQL.

```clojure
{:name "Payout" :schema payout-schema :tag-mappings [...] :decide ...
 :requires-approval true
 :approval-role "treasurer"              ; the Role name an approver needs (default: any admin)
 :approval-deadline-seconds 86400        ; when a proposal expires (default: never)
 :approval-allows-self-approval false}   ; may the proposer approve it (default: no)
```

Every start sets the policy, and one a later deploy stops declaring stays, as skilj keeps it:
remove it with GraphQL's `registerCommandType(requiresApproval: false)`.

**Sensitive fields.** A type can declare fields to store encrypted, each under the key of
its subject, so forgetting the subject makes them unreadable everywhere at once:

```clojure
{:name "Registered" :schema registered-schema
 :sensitive-fields [{:field "name" :subject-key "patient" :subject-field "patient_id"}]}

(skilj/start! {... :key-provider (skilj.encryption/key-file-provider "/etc/skilj/master.json")})
(skilj/reveal app "clinic" event)               ; the event with its sensitive fields decrypted
(skilj/forget-subject! app "clinic" "patient" "p1")   ; erases the patient's copies, then its key
```

The encryption is skilj's: a data key per subject in `encryption_keys`, wrapped by the key
provider, and each field AES-256-GCM encrypted in skilj's format. Point skilj (Rust)
instances at the same key file, or the same Vault key, and either side reads what the other
wrote, which
`scripts/encryption-interop.sh` checks against skilj-core's own code. `decide` sees the
history decrypted; projections and REST reads see the stored ciphertext, as in skilj.

A projection that keeps a sensitive field stores that ciphertext in its state. Declare whose
it is, and GraphQL decrypts it for readers entitled to that subject:

```clojure
{:name "PatientProfile" :subject-key "patient"          ; skilj's SUBJECT_KEY
 :keys (fn [event] [(-> event :payload :patient_id)])   ; the instance key is the subject's value
 ..}
```

Those are grants with `canReadSensitive`, and the Role that is the subject itself. Everyone
else sees ciphertext. So does every reader when the projection declares no `:subject-key`, or
once the subject is forgotten. Only that one subject's key is tried. `skilj/projection`, in-process, returns the
state as stored.

As skilj's does, `start!` refuses to start when stored data keys were wrapped by a key it
doesn't know (`encryption_key_provider_changed`), or by other key material under the same
name, such as a key file recreated at its path (`encryption_key_material_changed`).
To keep the master key out of the process, use skilj's Vault Transit provider instead. It
works with HashiCorp Vault or OpenBao:

```clojure
(require '[skilj.vault :as vault])
(skilj/start! {... :key-provider (vault/vault-transit-provider-from-env "skilj")})
;; or (vault/vault-transit-provider "https://vault:8200" "skilj" token
;;      :mount "transit" :token-file "/vault/agent/token" :namespace "team")
```

Vault wraps and unwraps the data keys, and a rotation's rewrap happens inside Vault with
Transit's batch `rewrap`. A retirement raises the key's `min_decryption_version`, so Vault
itself refuses the old versions. A bounded context's own key is the Transit key of that name
on the same mount. `test/skilj/vault_test.clj` checks it against Vault 1.17 and OpenBao 2.1.0
in containers.
Data keys a version of skilj before key providers wrapped under its raw master key are read
with `:legacy-encryption-master-key` (32 bytes, or 64 hex digits). The worker rewraps them
with the key provider, after which the option can be removed. Until then `start!` refuses to
start without it (`encryption_legacy_master_key_required`), or with a key that opens none of
them (`encryption_legacy_master_key_changed`).

**Secrets.** Credentials an adapter needs, such as an OAuth refresh token or an API key, are
kept as skilj keeps them (docs/architecture.md §211): versioned, sealed under a data key of
their own, and fetched only by a Role granted that one secret, never by a normal read:

```clojure
(skilj/put-secret-value! app "crm" "github-oauth" (skilj/secret-value token)
                         {:expires-at (.plusSeconds (java.time.Instant/now) 3600)})
(skilj/grant-secret-access! app "crm" "github-oauth" adapter-role-id)
(with-open [v (skilj/fetch-secret-value! app "crm" "github-oauth" adapter-role-id)]
  (call-github (skilj/expose v)))
```

Storing a value again makes the next version and destroys the previous version's data key in
the same transaction, so the old value is gone for good. `revoke-secret!` does the same to
the active version without a successor. A fetch checks the grant first: a Role without one
gets `:secret-access-not-granted`, whether the secret exists or not, and an admin has no
override. The fetch is recorded on the version as its last read (`active-secret` and
`active-secrets` show that with the rest of the metadata, never the value). Expiry is advisory:
`secret-needs-refresh?` says when to refresh, and a fetch still answers an expired version. A
`SecretValue` prints and logs as `#<SecretValue>`, JSON refuses to serialize it, and closing it
overwrites its characters. The strings `expose` returns are the caller's to look after.
Instances of skilj (Rust) fetch what skilj-clj stores, and the other way round, which
`scripts/encryption-interop.sh` checks.

**Retractions and doubts.** A decision can say an earlier event is no longer endorsed, or
under investigation, by appending skilj's built-in `EventRetracted`, `EventDoubted` or
`DoubtLifted`. Declare `:retractions` and `:doubts` on the bounded context (`true`, or the
owner tag key, as skilj's `retractions_owned_by`). The store checks each against its target
under the lock, answering a typed rejection (`already_retracted`, `no_open_doubt`, ...), and
gives it the target's tags and type, so every query that found the event finds what was said
about it:

```clojure
{:retractions true :doubts true :event-types [...] :command-types [...]}

(fn decide [{:keys [position]} _events _ctx]
  (skilj/accept (skilj/requiring-target-tags (skilj/retract position :wrong-data-submitted "typo") ["account"])
                (skilj/event "Booked" corrected-payload)))
```

**Deadlines.** A bounded context can schedule a command for later in reaction to an event,
and cancel it in reaction to another, as skilj's `ScheduleDeadline` and `CancelDeadline` do
(on the same tables, so either runtime may fire what the other scheduled):

```clojure
{:deadlines [{:name "PaymentDue" :on "OrderPlaced" :command-type "RemindPayment"
              :schedule (fn [{:keys [order_id]}]
                          {:fire-at (.plus (java.time.Instant/now) (java.time.Duration/ofDays 3))
                           :payload {:order_id order_id} :tags [{:key "order" :value order_id}]
                           ;; optional: :expires-at, and :recurrence {:schedule "0 0 9 * * *" :policy :skip}
                           })}]
 :deadline-cancels [{:name "PaymentMade" :on "OrderPaid" :deadline "PaymentDue"
                     :cancel-tags (fn [{:keys [order_id]}] [{:key "order" :value order_id}])}]}
```

The worker fires a due deadline's command under the client id `"deadline"` and the key
`skilj-deadline:<id>`, so it runs once; decide gets `:deadline {:scheduled-at :deadline-at
:expired}` in its context. A failing command is retried with backoff and then parked (see
parked deliveries); `(skilj/run-deadlines! app now?)` runs a tick by hand.

**Cross-context routes.** One bounded context's events can become another's commands, as
skilj's `CrossContextRoute`s do (sharing their cursors and keys):

```clojure
{:routes [{:name "BillOrder" :on "OrderPlaced" :target-context "billing" :command-type "OpenInvoice"
           :route (fn [{:keys [order_id]}] {:order_id order_id})}]}   ; nil skips the event
```

Each event's command is submitted once, under the client id `"cross-context-route"`; a
failing one holds the route back, is retried with backoff and then parked. The worker runs
them; `(skilj/run-routes! app)` runs them by hand.

**Private fields.** A type can declare fields that only some readers see. They are stored
as written; REST reads show them as `null`, and GraphQL shows them to their default reader
(`:own`: the record's creator; `:addressed`: the Role its `:addressee-field` names;
`:capability`: a grant holding the capability) and to Roles given a private field grant.
An external event of such a type keeps `[redacted]` as its source message. A projection folds
them unredacted, so `start!` logs each projection consuming such a type, as skilj does: keep
them out of its state, or put it behind `:requires-capability`.

```clojure
{:name "Noted" :schema noted-schema
 :private-fields [{:field "note" :kind :own}
                  {:field "diagnosis" :kind :capability :capability "medical"}
                  {:field "reply" :kind :addressed :addressee-field "to"}]}
```

**Projections behind a capability.** With `:requires-capability "staff"` (skilj's
`REQUIRES_CAPABILITY`), only a grant holding that capability reads the projection over
GraphQL. For anyone else it doesn't exist: it isn't in their schema either. The declaration
is stored when the projection is registered, replacing what was stored before, and a change
to it needs no rebuild. `skilj/projection` reads in process without checking it, and
`skilj/query-projection` checks it as GraphQL does (see [Reading as a caller](#reading-as-a-caller)).

**Blind tags.** A tag can hold a keyed hash of a field rather than the field, so a
consistency query can keep a value unique (an email address, a national id) without the
value being stored, even when the field is sensitive. The hash is skilj's: HMAC-SHA256
under a key derived per bounded context and tag key from `:blind-index-key`. Rust and
Clojure instances on one database need the same key, and match each other's tags.

```clojure
{:blind-tags [{:tag-key "email" :normalize skilj.blind/email :normalizer-version 1
               :erasure {:subject-key "customer" :subject-tag "customer"}}]   ; or :keep
 :command-types [{:name "Register" :schema schema
                  :tag-mappings [{:key "customer" :field "customer_id"}
                                 {:key "email" :field "email" :blind true}]
                  :consistency-query [{:event-types ["CustomerRegistered"]
                                       :tag-mappings [{:key "email" :field "email" :blind true}]}]
                  :decide ...}] ...}
```

Every mapping of the key must be blind. Bump `:normalizer-version` only with a migration:
startup refuses a version, or a key, that differs from the stored one, because the hashes
would stop matching. To replace a key, configure the new one with the old ones as
`:previous-blind-index-keys`; startup then wraps every stored tag under it. An erasure
`{:subject-key .. :subject-tag ..}` makes `forget-subject!` remove the subject's hashes, so
the value is free again; `:keep` keeps it taken. Over GraphQL, `queryEvents` and
`countEvents` look a value up with `{key, value, plaintext: true}`, for a grant that can
read sensitive fields. `skilj.blind/compact-uppercase` is the other built-in normalizer.

**Blobs.** A payload never carries large bytes: it carries a reference to a blob uploaded
first, `{"$blob": id, "sha256": .., "size": .., "media_type": ..}`, in a field the type
declares as a blob field. Every write checks each reference under the bounded context's
write lock: the field is declared, and the blob is this context's, not deleted, and matches
in size, hash, media type and subject. Anything else is refused (`:blob-reference-invalid`)
without taking a sequence. A blob field with a subject has its bytes encrypted under that
subject's data key, so `forget-subject!` erases them with the rest. A blob nothing
references is collected after `:blob-orphan-grace` (24 hours); a pending proposal or a
parked delivery holds the blobs it will replay.

```clojure
{:name "ContractSigned" :schema contract-schema   ; contract: an object with $blob, sha256, size, media_type
 :blob-fields [{:field "contract"}
               {:field "scan" :subject-key "customer" :subject-field "customer_id"}]}

(def ref (skilj/upload-blob! app "sales" "application/pdf" (io/input-stream "contract.pdf")))
(skilj/submit! app "sales" "SignContract" {:customer_id "c1" :contract ref})
(with-open [in (:stream (skilj/read-blob app "sales" (get ref "$blob")))] (io/copy in out))
```

The bytes are kept in the bounded context's own `blob_bytes` table by default, as skilj's
`PostgresBlobStore` keeps them; `:blob-store` takes another `skilj.blobs/BlobStore`. Rust
and Clojure read and collect each other's blobs. As in skilj, the column is `STORAGE
EXTERNAL`, so Postgres doesn't compress the bytes and each megabyte a read takes is sliced
off directly. A context made before that gets it at startup, from either runtime: a brief
`ACCESS EXCLUSIVE` lock on `blob_bytes`, once, changing only the column's metadata. Blobs
stored before stay compressed, and so slower to read, until uploaded again.

To keep the bytes out of Postgres, use the S3 store, skilj-blob-s3's `S3BlobStore`, on S3 or
anything S3-compatible:

```clojure
(require '[skilj.s3 :as s3])
(skilj/start! {... :blob-store (s3/s3-blob-store-from-env "my-bucket" "blobs")
                   :max-blob-bytes (* 1024 1024 1024)})
;; or (s3/s3-blob-store {:bucket "my-bucket" :prefix "blobs" :region "eu-west-1"
;;                       :endpoint "http://localhost:9000" :allow-http? true
;;                       :credentials (fn [] {:access-key-id .. :secret-access-key .. :session-token ..})})
```

`s3-blob-store-from-env` reads the `AWS_*` variables skilj's `from_env` reads for it: the
region, `AWS_ENDPOINT` and `AWS_ALLOW_HTTP` for an S3-compatible server,
`AWS_VIRTUAL_HOSTED_STYLE_REQUEST`, and static credentials with an optional session token.
For an instance profile, a web identity or ECS credentials, pass `:credentials`, a function
answering them for each request, for instance from the AWS SDK's provider chain (see the
`skilj.s3` docstring). Uploads go up in parts of 10 MiB, so `:max-blob-bytes` can go past
what Postgres holds, and a failed or too-large one is aborted. Objects are named
`<prefix>/<bounded context>/<blob id>` and signed as skilj's are, so Rust and Clojure share
the bucket. `test/skilj/s3_test.clj` checks the store against S3Mock 4.11.0 and Versity
Gateway v1.12.0, and `scripts/encryption-interop.sh` checks it against skilj-blob-s3 itself.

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

**Old payloads.** Registered schemas only grow, so a reshaped payload (a renamed or retyped
field) is read in its current shape by application code, as skilj's `upcast_payload` does it.
An event's `[:metadata :version]` is the schema version its payload was written under, and a
chain of steps rewrites older payloads, each into the shape of its `:to-version`:

```clojure
(def deposited-upcasts
  [{:to-version 2
    :transform (fn [{:keys [amount] :as p}]
                 (if (number? amount)
                   (-> p (dissoc :amount) (assoc :amount_cents (Math/round (* 100.0 (double amount)))))
                   p))}])

;; in decide, a fold, wherever events are read
(map #(skilj/upcast % deposited-upcasts) events)
```

`(skilj/upcast-payload payload version chain)` does the same for a bare payload. Nothing is
stored or registered, and the steps run in the order given.

## API

| | |
|---|---|
| `(skilj/start! config)` | Connects, migrates, creates and registers the contexts, starts the background worker. Config: `:database-url` (a `postgres://` or `jdbc:` URL) or `:datasource`, `:contexts`, `:client-id`, `:application-version`, `:background?`, `:poll-interval-ms`, `:scheduler-interval-ms`, `:max-items-per-batch`, `:max-events-per-read`, `:key-provider`, `:legacy-encryption-master-key`, `:identity-provider` (enables GraphQL), `:master-key-rotation` (`{:every :retire-after :check-interval}`, `java.time.Duration`s; skilj's `MasterKeyRotation`), `:max-payload-bytes`, `:warn-payload-bytes`, `:route-retry`, `:deadline-retry`, `:idempotency-key-retention` and `:deadline-retention` (`java.time.Duration`s, default 48 hours and 30 days, `nil` keeps forever), `:slow-command-read-warning` and `:slow-command-decide-warning` (`java.time.Duration`s, default 250 ms and 10 ms, `nil` never warns), `:blob-store`, `:max-blob-bytes` (64 MiB), `:blob-orphan-grace` (24 hours) and `:graphql-limits` (skilj's `GraphqlLimits`: body size, depth, complexity, expensive fields and websocket bounds; see `skilj.graphql.limits/defaults`), `:graphql-federation` (`{:prefix :publish}`, see [Federation](#federation)) and `:agent-endpoint` (`true` or `{:url}`, see [Commands as AI-agent tools](#commands-as-ai-agent-tools)). |
| `(skilj/start-rest-server! app opts?)`, `(skilj/rest-handler app)` | The REST surface, and `/graphql` with an identity provider, served or as a handler. See below. |
| `(skilj/forget-subject! app ctx subject-key subject-value)` | Erases a subject: its unencrypted copies, then its data key. |
| `(skilj/upload-blob! app ctx media-type bytes opts?)` | Uploads a blob (an InputStream, bytes or a string) and returns its reference. `opts`: `:subject-key` and `:subject-value` to encrypt it for a subject. |
| `(skilj/put-secret-value! app ctx name value opts?)` | Stores the next version of a secret (`value` from `skilj/secret-value`), rotating the one before it. `opts`: `:expires-at`. Returns its metadata. `revoke-secret!` ends the active version. |
| `(skilj/fetch-secret-value! app ctx name role-id)` | The secret's value as a `SecretValue` (`skilj/expose` for its text), for a Role granted it with `grant-secret-access!` (`revoke-secret-access!` ends that). `active-secret` and `active-secrets` give the metadata. |
| `(skilj/read-blob app ctx id opts?)` | `{:reference .. :stream ..}`, the bytes checked against the reference as they're read, or nil when the blob is gone. `opts`: `:as` a caller or `:credential` an event read token's, checked as `GET /v1/blobs/..` checks it (nil when refused). |
| `(skilj/collect-blobs! app)` | One collection pass now, as the worker runs every minute: orphans past the grace deleted, deleted blobs' bytes removed. |
| `(skilj/stop! app)` | Stops the worker and closes the pool. |
| `(skilj/submit! app ctx command payload opts?)` | `opts`: `:idempotency-key`, `:correlation-id`, `:causation-id`, `:client-id`. Returns `:accepted`, `:rejected` or `:deduplicated`. Throws `ex-info` with `:skilj/error` for what isn't a decision (invalid payload, unregistered type, ...). |
| `(skilj/dry-run app ctx command payload)` | What decide would say right now, writing nothing: `{:accepted true :events [..]}` or `{:accepted false :kind .. :reason ..}`, with the `:matching-events`. |
| `(skilj/submit-batch! app ctx items)` | Submits `{:command-type :payload ...}` items in order, each answered as if sent alone; a refused one is `{:outcome :failed :error ..}` and the rest still run. Not a transaction. |
| `(skilj/trigger! app credential payload opts?)` | Submits a command through a command token: the token names the type and is the client. `trigger-batch!` (`{:stop-at-first-failure true}`) and `dry-run-trigger` (only the decision) go with it. |
| `(skilj/events app ctx {:after :limit :types})` | Events in sequence order, as stored and without access checks. |
| `(skilj/matching-events app ctx query)` | The events a query selects, e.g. `[{:event-types [] :tags [{:key "wallet" :value "w1"}]}]`. |
| `(skilj/projection app ctx name key?)` | `{:state .. :as-of-sequence ..}` of one instance as stored (`key` is `""` for an unkeyed projection). |
| `(skilj/subscribe! app ctx handler {:from :beginning\|:latest\|n})` | Calls `handler` for each event, in order, written by any instance. Returns an unsubscribe function. With `:as` a caller, see [Reading as a caller](#reading-as-a-caller). |
| `(skilj/query-events app caller ctx opts?)`, `(skilj/count-events app caller ctx opts?)` | The events a Role's admin grant reaches, rendered for it, as GraphQL's `queryEvents` and `countEvents` answer. See [Reading as a caller](#reading-as-a-caller). |
| `(skilj/query-projection app caller ctx name key? opts?)` | A projection instance as a Role's grant may read it, as GraphQL's `projection` answers. `opts`: `:wait-for-sequence`. |
| `(skilj/fetch-events app credential opts?)` | The events an event read token reads, as `GET /v1/events` answers. `consume-events`, `acknowledge-events!` and `search-used-tags` are its other routes. |
| `(skilj/catch-up! app)` | Catches up async projections, building rebuilds and snapshots now, and promotes caught-up rebuilds. `catch-up-snapshots!` does only the snapshots. |
| `(skilj/snapshot app ctx name tag-value)` | A declared snapshot's stored row, `{:state .. :as-of-sequence .. :version .. :owner ..}`, or nil. |
| `(skilj/run-master-keys! app)` | One check of the master keys' lifecycle now, as the worker runs it every `:check-interval` of `:master-key-rotation`: new provider versions recorded, a scheduled rotation, data keys rewrapped under the version in use, old versions retired after `:retire-after` (30 days), unused bounded-context keys deleted. |
| `(skilj/run-retention! app now?)` | Deletes, in every bounded context, the idempotency keys and external message keys past `:idempotency-key-retention` and the deadlines resolved longer ago than `:deadline-retention`, as the worker does (keys first an hour after start, then every minute; deadlines every hour). |
| `(skilj/run-scheduler! app now?)` | Fires what's due for the scheduled event types now (or at the instant `now`). Returns the events written. |
| `(skilj/create-external-event-token! app ctx event-type opts?)` | Mints a token for submitting external events of one type. `create-direct-creation-token!`, `create-command-token!` and `create-event-read-token!` (`:start-from` `:beginning`/`:latest`/`:at-sequence`/`:at-time`) mint the other kinds. `opts`: `:scope`. Returns the token with its `:credential` (`<id>.<secret>`), shown only this once. |
| `(skilj/submit-external-event! app credential item)` | Creates an event through an external event token; `:created` or `:redelivered`. `submit-external-events!` takes a batch (`{:stop-at-first-failure true}`), `create-direct-event!` uses a direct creation token. |
| `(skilj/revoke-token! app id)`, `(skilj/token app id)`, `(skilj/tokens app ctx)` | Revokes a token; reads one or all of a context's, without secrets. |
| `(skilj/projection-rebuilds app ctx name)` | `{:pending .. :building ..}`: the projection's staged and running rebuilds. |
| `(skilj/rebuild-projection! app ctx name)` | Starts the pending rebuild (`:no-projection-rebuild-staged` if there is none). |
| `(skilj/discard-projection-rebuild! app ctx name)` | Drops the pending rebuild. |

Events handed to application code look like:
`{:sequence 3 :event-type "Deposited" :payload {:wallet_id "w1" :amount 5} :tags [{:key "wallet" :value "w1"}] :metadata {:version 1 :client-id .. :created-at #inst .. :correlation-id .. :causation-id ..} :origin {:kind "command_triggered" :command-id 4} :bounded-context "wallet"}`.

### Reading as a caller

`events`, `projection` and `subscribe!` read what is stored, as application code that owns the data
would. To read on behalf of someone, as skilj's GraphQL and REST surfaces do, name the caller. skilj
has no in-process reads, so these answer what those surfaces answer, with the same checks and
rendering, through the same code:

```clojure
;; a Role: by id, by the subject a verified JWT names, or by the JWT itself
(skilj/query-events app {:external-subject "auth0|42"} "wallet" {:event-types ["Deposited"]})
(skilj/query-projection app {:role-id role-id} "wallet" "Balance" "w1" {:wait-for-sequence 12})
(skilj/subscribe! app "wallet" handler {:as {:jwt jwt} :from :beginning :on-end on-end})

(skilj/read-blob app "wallet" blob-id {:as {:role-id role-id}})

;; an event read token's credential
(skilj/fetch-events app credential {:after next-cursor :filters [{:field "amount" :operator :greater-than :value "5"}]})
(skilj/read-blob app "wallet" blob-id {:credential credential})
```

- A Role needs an active grant in the bounded context: an admin grant for `query-events` and
  `count-events` (skilj's QueryEvents), any grant for `query-projection` and a subscription. A grant
  with a scope reads only its owner's events and instances. A projection's required capability
  hides it from a grant without it.
- Sensitive fields are decrypted where the grant may read them (`canReadSensitive`, or the Role
  is the subject). Private fields are null unless the Role is entitled, and an external event's
  source content is `[redacted]` when its type has either. A token reads sensitive fields as
  stored and private fields null.
- A blob is read as `GET /v1/blobs/..` decides it: the caller must be shown it in some event
  referencing it, and a blob it may not read is absent (nil).
- The Role is looked up at each read, so a revoked grant or Role is refused at once. A
  subscription reads the grant again with each batch, and once the grant is gone it ends and
  calls `:on-end`. A subscription as `{:jwt ..}` also ends once the JWT has expired, as skilj
  closes a websocket connection then.
- Refusals are `ex-info` with `:skilj/error` and `:skilj/code`, skilj's code and message:
  `:grant-not-active`, `:unknown-event-type`, `:unknown-projection`, `:grant-scope-mismatch`,
  `:token-not-active` and so on.

## The REST surface

skilj-clj serves skilj-rest's routes under `/v1`, so adapters, broker bridges and workflows
can talk to either runtime. Requests, response bodies, status codes and error bodies are the
same, down to the plain-text answers to malformed JSON. `scripts/rest-conformance.sh` sends
the same 156 requests to the Rust demo server and to skilj-clj on one database and compares
the answers.

skilj's broker bridges (skilj-kafka, skilj-amqp and skilj-nats) talk to skilj only through
these routes, so they work against skilj-clj unchanged. Point a bridge's skilj base URL at
skilj-clj's REST server. `scripts/bridge-conformance.sh` runs the bridges' own code, with a
fake broker in place of the real one, against the Rust demo server and against skilj-clj on
one database. It covers each bridge's inbound messages, with their redeliveries, idempotency
keys and dedupe watermarks, plus batches, parked deliveries, blob offload and the outbound
cycle, partitioned and with a failing broker. It then compares what each server answered and
what each run stored.

```clojure
(def server (skilj/start-rest-server! app {:port 8080}))   ; on http-kit
((:stop server))

(def handler (skilj/rest-handler app))   ; or mount it in your own server:
(handler {:method "POST" :path "/v1/commands/trigger" :headers {"authorization" "Bearer <id>.<secret>"
          "content-type" "application/json"} :body "{\"payload\":{...}}"})
```

| Route | |
|---|---|
| `POST /v1/events/external`, `/v1/events/external/batch` | External events, with `dedupe` or an `Idempotency-Key`. |
| `POST /v1/events/direct` | A direct event. |
| `POST /v1/commands/trigger`, `/v1/commands/trigger/batch`, `/v1/commands/dry-run` | Commands through a command token. |
| `GET /v1/events`, `/v1/events/consume`, `POST /v1/events/consume/ack`, `GET /v1/events/tags` | Reading one event type with an event read token: filters (`filter=field:op:value`), cursors with epochs, server-side read cursors (`mode=auto` or `manual`). |
| `POST /v1/parked-deliveries` | Parking a delivery an adapter gave up on. |
| `POST /v1/blobs/{boundedContext}`, `GET /v1/blobs/{boundedContext}/{id}` | Uploading a blob (`Content-Type` its media type, `?subjectKey=&subjectValue=` for a subject) with a writing token whose type declares a matching blob field, or a Role's JWT whose grant holds `blob-upload`; downloading one through an event read token, or a Role that can read a record showing it. Anyone else is told it doesn't exist. |

## The GraphQL surface

Given an identity provider, the same server (or handler) answers `POST /graphql` as
skilj-graphql does, on graphql-java: callers present a bearer JWT, verified against the
provider's JWKS, that names an active Role by its external subject, and each caller gets the
schema skilj builds for its grants - the root fields its access reaches, and one object type
per projection it may read (`<context>_<Projection>`). Answers, errors and their codes,
hints and guides are skilj's; `scripts/graphql-conformance.sh` asks the Rust demo server and
skilj-clj the same questions, as the same callers, on one database, and compares the
schemas, the answers, the events each side writes and the registrations it stores.

```clojure
(def app (skilj/start! {:database-url "..." :contexts {...}
                        :identity-provider {:jwks-url "https://idp.example/.well-known/jwks.json"
                                            :issuer "https://idp.example/" :audiences ["skilj"]}}))
;; With no active superadmin yet, start! prints a bootstrap secret for the
;; createSuperadmin mutation, as skilj does.
```

JWKS fetches are cached for five minutes, capped at 2 MiB (2,097,152 bytes), and subject
to a 10-second total header-and-body timeout; oversized, stalled, malformed, or non-object
JWKS responses fail closed with `:jwks-fetch-failed`.

Served: roles, grants, capabilities and their delegation, and the access trail; bounded
contexts (list, add, archive, delete, and tenants created from a template and resynced
from it) and payload limits; access tokens; registering event and command types and
projections; event and command queries (`queryEvents`, `countEvents`,
`searchUsedTags`, `inspectEvent`, `fetchCommands`); submitting, batching and dry-running
commands; projections, their schemas and rebuilds; private field grants; forgetting a
subject; listing, discarding and retrying parked deliveries; command approvals (a command
of a type with an approval policy becomes a proposal, in process and over REST too); master
keys (the overview, rotation and assigning a bounded context its own key - rewrapping
older data keys and retiring old versions are left to skilj instances' background
lifecycle; skilj-clj never destroys key material).

Subscriptions (`allEvents`, `eventsByType`, `projectionUpdates`) are served over a
WebSocket on `GET /graphql`, with skilj's protocols (`graphql-transport-ws`, and the older
`graphql-ws`): the caller authenticates in `connection_init`'s payload
(`{"Authorization": "Bearer <jwt>"}`), and the connection is closed as skilj closes it - 4408
without `connection_init` within 10 seconds, 4403 when the credential expires, 4401 when the
Role is revoked. Events arrive in sequence order, each once, resumed from `fromSequence`
when given; a revoked grant ends the subscription with `grant_not_active`.

A tenant's commands and projections run on its template's declaration, in process, over
REST and over GraphQL alike. A new sync projection registered over GraphQL is folded over
existing events only when this engine declares it (its fold lives in code). Types with blob fields are left to skilj to register.

### Federation

`:graphql-federation` makes `/graphql` an Apollo Federation v2 subgraph, for Apollo Router,
Hive Router or Gateway, Cosmo or schema stitching to compose into a larger graph, as
skilj's `graphql_federation` does:

```clojure
(def app (skilj/start! {... :graphql-federation {:prefix "ledger" :publish ["banking"]}}))
(spit "ledger.graphql" (skilj/federation-sdl app)) ; for `rover subgraph publish --schema`
```

- Every type and root field gets the prefix (`LedgerRole`, `ledgerSubmitCommand`), so another
  subgraph, or a second skilj service, can't collide with it. Clients that call this service
  directly use the prefixed names too.
- The description a router composes (`federation-sdl`, or `{ _service { sdl } }`, answered to
  anyone) names only the bounded contexts under `:publish`. One made from a template is never
  in it, nor is a projection requiring a capability. Root fields for admins are marked
  `@inaccessible`: callable here, absent from the supergraph.
- Each projection's type is an entity keyed by `projectionKey`, its instance key. `_entities`
  answers an instance as `projection` does for the same caller. Publishing grants nothing:
  the router must forward the caller's `Authorization` header.

The description is byte for byte the one skilj publishes for the same registrations
(`test/skilj/federation/`, copies of skilj's recorded ones), so its composition checks
and router notes (skilj's docs/architecture.md §194) hold here as well. A new projection
is in the supergraph once the description is published again.

## Commands as AI-agent tools

An AI agent can submit commands as MCP tools, at `POST /v1/mcp` on the same server or
handler, as with skilj's `agent_router`. Turn the endpoint on, and mark the command types to
offer; nothing else is a tool:

```clojure
{:name "Withdraw" ...
 :agent-callable true
 :description "Withdraws an amount from a wallet, when its balance covers it."
 :rejection-kinds ["insufficient_funds"]}       ; told to the agent, not checked

(def app (skilj/start! {... :agent-endpoint true}))
```

```sh
claude mcp add --transport http wallet https://api.example.com/v1/mcp \
  --header "Authorization: Bearer <credential>"
```

- The tool is named `<context>-<Command>`, a tenant's `<tenant>-<Command>`. Without a
  `:description` it uses the payload schema's. `start!` refuses a marked type that can't be a
  tool (`:agent-tool-refused`): a name over 64 characters, or a recursive payload schema.
- The credential is a JWT or a command token. A JWT's Role sees and calls the marked
  commands it may submit, authorized as `submitCommand` is, approval policies included. A
  command token sees its own command, when that is also `:rest-trigger-allowed`. Give an
  agent a Role or token of its own, with only the grants it needs.
- A rejection answers its kind and reason, so the agent can recover. A retry with the same
  `idempotency_key` isn't applied twice.
- `:agent-endpoint {:url "https://api.example.com/v1/mcp"}`, the endpoint's public URL, turns
  on OAuth discovery: clients find the identity provider by themselves. The endpoint then
  accepts only JWTs whose `aud` includes exactly that URL, so not the ones GraphQL accepts.
  Ports must be in `1..65535` (omitting the scheme's default port), IPv6 and numeric IPv4
  literals must be in canonical form, and host names use LDH/underscore characters (with
  punycode rather than raw Unicode).
- Requests with an `Origin` header are refused, so browser clients don't work.
- `(skilj/agent-tool-definitions contexts)` gives the definitions as data, for an agent
  framework's own function calling.

`scripts/agent-conformance.sh` compares the answers with the Rust demo server's. skilj's
docs/ai-agents.md says more about running one behind an agent.

## A debugging MCP server

When a command is rejected during development, an agent can ask the application's own
read-only MCP server why, instead of guessing from the error or writing SQL. It is skilj's
`skilj::mcp::run`: serve it from an entry point of the application's own, with the config the
application gives `start!`, as `examples/wallet/mcp.clj` does:

```clojure
(defn -main [& args]
  (System/exit (skilj.mcp/run args config)))   ; DATABASE_URL, or the config's :database-url
```

```sh
claude mcp add wallet -- clojure -M:example-mcp
```

It speaks MCP over standard input and output, and offers six tools:

- `list_bounded_contexts` and `describe_bounded_context`: what the database stores, type by
  type, with schemas, tag mappings and protected fields.
- `read_events`: a bounded context's newest events, narrowed by type and tags, each with
  whether it was retracted or is in doubt.
- `command_history`: the events a command would be decided on, read with the command type's
  declared consistency query (or the default one), its snapshot items and its blind tags.
- `replay_command`: decide replayed on that history, writing nothing: the events it would
  append, or the rejection.
- `reconciliation_state`: what startup would do with the application's declarations now, the
  doctor's errors and warnings (see below) and its preflight's verdict.

It writes nothing: every connection has `default_transaction_read_only` on. It decrypts
nothing: sensitive fields show as `[redacted: sensitive]` and private ones as
`[redacted: private]`, and a replay is refused when the command type or its history has a
sensitive field. It still shows every event to whoever runs it, so use it on local and
development databases, never in production.

- A blind tag is derived only with the configured `:blind-index-key`, and only when the
  stored tag's fingerprint matches it. Otherwise the history is read without that tag,
  `exact: false` says why, and nothing is replayed.
- While it serves, `System/out` goes to standard error, so nothing the application prints
  mixes with the protocol.
- `mcp agent-tools` (`(skilj.mcp/run ["agent-tools"] config)`) prints the tool definitions of
  the command types marked `:agent-callable`, connecting to nothing.
- `--local` serves local mode's running server, skilj's or skilj-clj's, found from its data
  directory (see "Local mode"); it starts and stops nothing.

`scripts/mcp-conformance.sh` sends 123 cases to the Rust demo's server and to skilj-clj's,
on one database, and compares what each writes back, byte for byte: `reconciliation_state`
too, before and after the stored types are changed to disagree with the declarations.

## Checking declarations before starting: the doctor

`start!` stops at the first thing it refuses. The doctor lists everything instead, without
starting anything or writing: skilj's `SkiljBuilder::doctor`. It reports what `start!` would
refuse about the config and the declarations, and with a database, every declared type
against the one stored, the stored blind tags and data keys, and what startup would change or
refuse in the database.

```clojure
(require '[skilj.doctor :as doctor])
(def report (doctor/doctor config))            ; the config start! takes; never throws
(doctor/has-errors? report)
(println (doctor/report-text report))          ; or (doctor/report-json report), laid out as skilj's
;; error[schema_incompatible] wallet: event_type Deposited (amount): event type Deposited in
;; bounded context wallet: this schema change is not backwards compatible: field amount: type changed
;;   hint: ...
;; preflight: UpToDate: nothing
;; doctor: 1 error(s), 0 warning(s), 0 note(s); database checked
```

Each finding has skilj's severity, stable code, place (`:bounded-context`, `:kind`, `:name`),
the `:fields` it names, a message, and skilj's hint and guide. Errors are what `start!` would
refuse or skip. Warnings start fine but are likely not meant: `command_reads_nothing`,
`command_tag_unmatched`, and `encryption_master_key_not_configured` for sensitive fields
without a `:key-provider`. `{:check-database? false}` runs only the checks that need no
database. For an entry point, `skilj.doctor/run` reads `DATABASE_URL` (or the config's
`:database-url`), takes `--format text|json`, and exits 1 with an error, 0 otherwise and 2 for
a usage error; `examples/wallet/doctor.clj` (`clojure -M:example-doctor`) is one. With
`--local`, and the server stopped, it starts local mode's existing data, checks it and stops it
again (`local_postgres_in_use` when a server runs on it), also when interrupted: Ctrl-C or
SIGTERM stops the server it started and exits 130, as skilj's does.

The report's `:preflight` is the database's inspection (`skilj.preflight/inspect`, see
"Upgrading a database"), its refusals and unknowns forwarded as findings as skilj forwards
them. It differs from skilj's where skilj-clj's startup does. skilj-clj registers as the
system, with no reconciliation role, so no grant is checked, and skilj's preview of each
registration in the preflight (`registrations`) is left empty: the findings cover the
registrations.

## Upgrading a database

A bounded context an older skilj provisioned, back to v0.0.1, is brought up to the shape a
current one has by `start!`, with skilj's own patches, in skilj's order and with skilj's SQL
(`skilj.upgrade`, docs/architecture.md §158, §159, §249 and §256 in skilj): about forty-five
on every bounded context, those that find nothing to do reading only the catalog. Those that
rewrite rows rewrite them as skilj's do: the tag dictionary built from every event's tags,
protected external source content scrubbed, duplicate parked deliveries deleted, idempotency
keys keyed by client, and the scoping tags of pending proposals and parked deliveries
derived. The indexes on tables that grow with traffic are built with `CREATE INDEX
CONCURRENTLY`, and the worker builds those left over, for a context an older instance
created later or a build cut short, every minute. Two instances, Rust or Clojure, may
upgrade one database at once.

```clojure
(require '[skilj.preflight :as preflight])
(def report (preflight/inspect ds))         ; reads only, in one snapshot
(:verdict report)                           ; :up-to-date, :upgrade-needed or :refused
(println (preflight/report-text report))    ; or (preflight/report-json report), laid out as skilj's
(preflight/migrate! "postgres://..." {:lock-timeout (java.time.Duration/ofSeconds 5)})
(skilj/start! (assoc config :schema-changes :refuse))
```

`inspect` is skilj's upgrade preflight: the global migrations, the schema level, the admin
context's access trail, and each bounded context against the shape skilj recorded
(`resources/skilj/sql/bounded_context_shape.txt`, skilj's own file), with the patches that
rewrite rows, the locks each takes and the rows they touch (estimates, or exact with
`{:exact-counts? true}`). On one database it reports what skilj's reports, field by field.
`migrate!` does what startup does to the schema and nothing else, for a deploy job; with
`:lock-timeout` a step waiting on a lock gives up, the steps before it stay committed, and a
rerun completes. An instance started with `:schema-changes :refuse` refuses a schema that
needs upgrading (`schema_upgrade_required`) and leaves the concurrent index builds to its
worker.

## Local mode: an embedded Postgres

For development and single-user use, `skilj.local` runs a real PostgreSQL server in a data
directory of the process's own: skilj's `skilj::local`. It is the same schema, migrations and
behaviour as production; only who owns the server differs.

```clojure
(require '[skilj.local :as local])
(def pg (local/start! (local/config-from-env)))     ; installs Postgres on first use
(def app (skilj/start! {:database-url (local/database-url pg) ...}))
(println (local/display-url pg))                    ; the URL without its password
...
(skilj/stop! app)
(local/shutdown! pg)                                ; or (.close pg), so with-open works
```

```sh
clojure -M:example --local          # the wallet example, on local mode's data
```

The config is skilj's `LocalConfig`, from `SKILJ_LOCAL_DATA_DIR` (by default `skilj/postgresql`
under `%LOCALAPPDATA%`, `$XDG_DATA_HOME` or `~/.local/share`), `SKILJ_LOCAL_PORT` (a free port
when unset), `SKILJ_LOCAL_DATABASE` (`skilj`) and `SKILJ_LOCAL_CLEANUP` (delete the data on
shutdown). A malformed value is refused rather than ignored.

Everything on disk is skilj's, so skilj and skilj-clj start each other's data directories, and
take turns on them:

- the data directory, initialized as skilj's `initdb` does it, and the database in it;
- `<data_dir>.pgpass`, the superuser's random 256-bit password, owner-only;
- `<data_dir>.lock`, which every start and every `:cleanup` shutdown holds while it makes,
  starts or removes the cluster. skilj takes it with `flock`, and on Linux Java's file locks
  don't see `flock` locks, so skilj-clj takes it through util-linux's `flock` command;
- `<data_dir>.keys.json` (`local/key-file`), where local mode keeps the encryption master key
  for a `skilj.encryption/key-file-provider`;
- PostgreSQL itself, pinned per major as skilj pins it: a new data directory runs 19.0.0, one
  created on 18 keeps 18.6.0, any other major is refused. A release is downloaded from
  theseus-rs/postgresql-binaries on first use, checked against its SHA-256, and unpacked into
  `~/.theseus/postgresql/<version>`, where skilj installs it too.

The server listens on 127.0.0.1 only, with fsync on. A start never stops a server it didn't
start: one running on the data directory, skilj's or skilj-clj's, fails the start with
`:in-use`, naming the command that stops it. `start-existing!` starts existing data and
creates nothing; `running-database-url` finds a server already running, for `mcp --local`. An
embedded server still up when the JVM exits is stopped then. As root, local mode runs the
system's Postgres as the `postgres` user instead, as skilj does. A failure is an ex-info with
`:skilj.local/error` (`:in-use`, `:no-database`, `:invalid-config` and the rest of skilj's
`local::Error`) and skilj's message.

`scripts/local-mode-interop.sh` runs the Rust demo server's `--local` and skilj-clj's on the
same data directories: each creates data the other starts, refuses to start what the other
runs, finds the other's server for `mcp --local`, and waits for the other's turn.
`scripts/local-mode-root.sh` checks the root backend in a container, both sides again.

## skilj's Rust tools

skilj's tools that talk to a deployment work with skilj-clj as they are, with no port:

- **skilj-tui**, the operator console, is a GraphQL client. Give it skilj-clj's `/graphql` as
  `--endpoint` and a Role's JWT as `--token`. Add `--graphql-prefix` when skilj-clj runs as a
  federation subgraph.
- **skilj-inspector** reads the database directly, so it reads skilj-clj's:
  `DATABASE_URL=... skilj-inspector`, or `skilj-inspector mcp` to serve the same reads to an
  agent.
- **skilj-temporal** starts and signals Temporal workflows from the events it reads over the
  REST routes. Give it skilj-clj's REST base URL and event read tokens that skilj-clj minted.

`scripts/tools-conformance.sh` checks this. It starts the Rust demo server and skilj-clj, each
alone on a fresh database, and writes the same to both. Then `scripts/tools-probe` drives each
tool's own code against each deployment, and the script compares what the tool showed:

- the TUI's screens, step by step through every tab: talking to each server directly, and
  to each as a federation subgraph;
- the inspector's console screens, what it decodes from each bounded context, and its MCP
  answers;
- what the Temporal bridge does against a Temporal test server: the workflows it starts and
  signals, its retries, and where it leaves its read cursors.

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
- **Sensitive fields, private fields, blind tags and blobs work alike on both sides.** This
  port encrypts, redacts, hashes and checks them as skilj does.
- **Configure the same `blind_index_key` everywhere.** Blind tags hash alike on both sides
  only under the same root key; a mismatch is refused at startup (`blind_index_key_changed`).
- **Declare a shared snapshot in both, with the same tag key, version, fold and initial
  state.** Both sides fold the same rows and trust each other's at the same `:version`.
- **Rebuilds use the same tables on both sides.** Either side can start a rebuild the
  other staged. While it builds, every instance that declares the projection folds it
  forward, and whichever one sees it caught up promotes it.
- **Either side upgrades a context the other's older release left.** They patch alike and
  take the same locks, so they may start on one database at once.

## Not ported (yet)

The Rust library is much larger than this port; `specs/STATUS.md` lists what's missing.
skilj's broker bridges need no port: they run against skilj-clj's REST surface as they are (see "The REST
surface"). Neither do skilj-tui, skilj-inspector and skilj-temporal (see "skilj's Rust
tools"). `specs/STATUS.md` has the details, by the specification's rule names.

## Building and testing

Use either the Clojure CLI (`deps.edn`) or Maven (`pom.xml`, kept in step with `deps.edn`).

```sh
# unit tests always run; database tests need a user that may create databases
export SKILJ_TEST_DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres
clojure -M:test        # or: mvn test

# the wallet example
SKILJ_DATABASE_URL=postgres://postgres:postgres@localhost:5432/wallet clojure -M:example
clojure -M:example --local       # on local mode's embedded Postgres instead

# the wallet's doctor: will its declarations work? (no database checked without the URL)
SKILJ_DATABASE_URL=postgres://postgres:postgres@localhost:5432/wallet clojure -M:example-doctor
clojure -M:example-doctor --local   # local mode's data, with its server stopped

# both ways against the Rust demo server (needs a skilj checkout with it built)
scripts/interop-with-rust.sh ~/projects/skilj $SKILJ_TEST_DATABASE_URL

# the REST surface, request by request against the Rust demo server's
scripts/rest-conformance.sh ~/projects/skilj $SKILJ_TEST_DATABASE_URL

# encryption against skilj-core's own code (builds scripts/crypto-probe with cargo)
scripts/encryption-interop.sh $SKILJ_TEST_DATABASE_URL

# skilj's broker bridges against the Rust demo server and skilj-clj (builds
# scripts/bridge-probe with cargo, or takes one built as BRIDGE_PROBE)
scripts/bridge-conformance.sh ~/projects/skilj $SKILJ_TEST_DATABASE_URL

# skilj-tui, skilj-inspector and skilj-temporal against the Rust demo server and skilj-clj,
# each on its own database (cargo build -p skilj-demo --bin server -p skilj-inspector first;
# builds scripts/tools-probe with cargo, or takes one built as TOOLS_PROBE; uses the Temporal
# test server skilj-temporal's tests download)
scripts/tools-conformance.sh ~/projects/skilj $SKILJ_TEST_DATABASE_URL

# the GraphQL surface, caller by caller against the Rust demo server's, on its own and as
# a federation subgraph (CONFORMANCE_PART=direct or federated for one of them)
scripts/graphql-conformance.sh ~/projects/skilj $SKILJ_TEST_DATABASE_URL

# the agent endpoint, request by request against the Rust demo server's
scripts/agent-conformance.sh ~/projects/skilj $SKILJ_TEST_DATABASE_URL

# the debugging MCP server, case by case against the Rust demo's (cargo build -p skilj-demo
# --bin server --bin mcp first)
scripts/mcp-conformance.sh ~/projects/skilj $SKILJ_TEST_DATABASE_URL

# local mode, the Rust demo server's --local and skilj-clj's on the same data directories
scripts/local-mode-interop.sh ~/projects/skilj

# local mode as root (the system's Postgres), in a postgres:19 container
scripts/local-mode-root.sh ~/projects/skilj

# the upgrade and the preflight: skilj's preflight (builds scripts/preflight-probe with cargo,
# or takes one built as PREFLIGHT_PROBE) and skilj-clj's on old, refused and empty databases,
# the same old contexts upgraded by the Rust demo server and by skilj-clj (pg_dump, via docker),
# and both starting on old contexts at once
scripts/upgrade-conformance.sh ~/projects/skilj $SKILJ_TEST_DATABASE_URL
```

The local mode tests in `mvn test` need PostgreSQL 19.0.0 in `~/.theseus/postgresql` (the
first start installs it), or `SKILJ_TEST_LOCAL_MODE` set to let them install it.

Some behaviour is checked against recorded Rust output: `test/skilj/serde_numbers.tsv`
(`scripts/serde-probe`), `test/skilj/cron_occurrences.tsv` (`scripts/cron-probe`), the
timestamp parsing cases in `test/skilj/timestamp_test.clj` (`scripts/timestamp-probe`), the
error codes, messages and hints in `resources/skilj/error_*.tsv`
(`scripts/extract-error-messages.py`, `scripts/extract-error-guidance.py`), the GraphQL
catalogue in `resources/skilj/graphql_schema.graphqls` (`scripts/capture-graphql-schema.sh`),
the admin context's event types (`scripts/capture-admin-event-types.sh`) and the reserved
event type schemas in `resources/skilj/reserved_event_types.json`
(`scripts/crypto-probe reserved-schemas`). `test/skilj/federation/` holds copies of skilj's
`skilj/tests/fixtures/federation/`. Regenerate them when skilj changes.

When skilj's bounded-context shape changes, regenerate the DDL templates from a context a
current skilj provisioned, on PostgreSQL 15–18 and on 19:
`scripts/capture-bounded-context-ddl.sh <url-pg17> <url-pg19>`. The global migrations in
`resources/skilj/migrations` must stay byte-identical copies of skilj-core's. New ones are
added to `skilj.migrate/migration-files`. So must the upgrade's SQL and skilj's recorded
shape in `resources/skilj/sql` (skilj-core's `src/db/sql`) and the old schemas the tests
upgrade: `scripts/check-sql-in-sync.sh ~/projects/skilj`. A new bounded-context patch in skilj
is ported into `skilj.upgrade`, in skilj's order.

## License

MIT OR Apache-2.0, as skilj.
