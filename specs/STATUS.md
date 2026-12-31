# skilj-clj against the specification

`specs/skilj.allium` is skilj's specification, shared by both implementations, and kept
identical to the copy in the skilj repository (`scripts/check-spec-in-sync.sh`). This file
lists what skilj-clj doesn't have yet, by the spec's rule and surface names. The tables
all exist, since the schema is skilj's, and a skilj instance on the same database keeps
serving them.

Before a release, everything the matching skilj release specifies is either implemented or
listed here as a gap.

## Implemented

- `ProcessCommand`, with consistency queries, idempotency keys and the sync projections the
  application declares. `decide` gets the instant the command is stamped with.
- `AddBoundedContext`, by the system, for the contexts an application declares at start.
- `RegisterEventType`, `RegisterCommandType`, `RegisterProjection` and their startup
  reconciliation, with `StampRegistration`'s `registered_by_version`.
- Schema evolution on re-registration: `schema_is_backwards_compatible` and additive-only
  tag mapping keys, a type's `schema_version` counting its schema changes, and keeping a
  newer stored registration when the instance's own declaration is older.
- `ReconcileEventTypeAtStartup` and `ReconcileCommandTypeAtStartup` in full: a stored
  sensitive or private field the declaration has nothing for at that path, and a stored owner
  tag key it doesn't name, kept (the merged protections, docs/architecture.md §102); the merged
  declaration checked as skilj's registration checks it, refused with the first problem in
  skilj's code and message; `RegistrationKeptNewer` for a newer application version or a
  stored shape that is an evolution of the declared one (§101); and an archived bounded
  context refusing the start (`bounded_context_archived`). A projection consuming an event type
  nothing registers is skipped, as skilj skips it.
- `ReportPrivateFieldProjections`: at start, each declared projection consuming event types with
  private fields is logged once, with those fields and its required capability, as skilj's
  `reconcile_projections` logs it (docs/architecture.md §177). Nothing changes.
- A `CommandApprovalPolicy` declared in code (`:requires-approval`, `:approval-role`,
  `:approval-deadline-seconds`, `:approval-allows-self-approval`, skilj's
  `CommandType::requires_approval` and the rest): set at every start that registers the type,
  refused out of range (`invalid_approval_policy`), and never removed by a deploy that stops
  declaring it.
- `RegisterProjection`'s three outcomes, created, trivially reconciled and rebuild staged,
  and `RebuildProjection`, `DiscardProjectionRebuild`, the rebuild's catch-up and its
  promotion, including the paused live fold and `LIVE_FOLD_COMPATIBLE`
  (`:live-fold-compatible`). In-process, so without access checks.
- Async projection catch-up. Sync projection folds, including skilj's refusal of a write
  that consumes a sync projection the instance doesn't declare.
- Partitioned catch-up of async projections (`:partition-count`), sharing partitions with
  skilj instances.
- `QueryProjection`, in-process without access checks (`projection`), and as a caller
  (`query-projection`, see reads in process as a caller below).
- `AuthoriseCommandTrigger`, `DryRunTriggerCommand` and `TriggerCommandBatch`, with the
  command token's credential, and `DryRunCommand` and `SubmitCommandBatch` in-process,
  without access checks.
- `CreateExternalEvent`, `CreateExternalEventBatch` and `CreateDirectEvent`, in-process:
  the adapter presents its token's credential, redeliveries are recognised by skilj's
  watermarks and message keys, and `RegisterEventType` reconciles
  `external_creation_allowed`, `direct_creation_allowed` and `event_read_allowed`.
- `CreateExternalEventToken`, `CreateDirectCreationToken`, `CreateCommandToken`,
  `CreateEventReadToken`, `RevokeToken` and `AccessTokenStartsActive`, in-process: with no
  RoleAccessMapping, they act as an unscoped admin of the context would.
- `CreateSystemEvent` and `SkipMissedOccurrences`: scheduled event types, with
  `next_occurrence_after` evaluated as skilj's `jiff-cron` dialect does it (checked against
  recorded output, `test/skilj/cron_occurrences.tsv`), and `RegisterEventType` reconciling
  `system_triggered_schedule` and `missed_occurrence_policy` and anchoring
  `schedule_position` when scheduling is switched on. A scheduler only raises the types its
  own application declares.
- The REST surface (skilj-rest's routes under `/v1`): `ExternalEventIngestion`,
  `DirectCreation`, `CommandTrigger` with dry runs and batches, `EventFetch` (`FetchEvents`,
  `ConsumeEvents`, `AcknowledgeEvents`, `SearchUsedTags`) and parking a failed delivery.
  The same requests, bodies, status codes, error codes, messages, hints and plain-text
  rejections as skilj-rest, checked side by side against the Rust server
  (`scripts/rest-conformance.sh`). `valid_filters` and `matches_filters` as skilj has them,
  database epochs, and read cursors shared with skilj instances.
- `SensitivePayloads`: sensitive fields encrypted on every write, under a data key per
  subject provisioned as skilj provisions it (`ProvisionEncryptionKey`), wrapped by skilj's
  key-file or in-memory key provider, including a bounded context's own assigned key;
  decrypted history for `decide` (`sensitive_history_unavailable`). Checked against
  skilj-core's own code (`scripts/encryption-interop.sh`).
- `ForgetSubject`, with skilj-graphql's erasure around it: parked deliveries naming the
  subject deleted (before and after), pending deadlines and command proposals forgotten,
  blobs encrypted for it deleted, then the key destroyed.
- Private fields: declared (`valid_private_fields`, no overlap with tags or sensitive
  fields), stored as written, redacted on every read the caller isn't entitled to (REST
  reads always), the source message of an external event `[redacted]` (and a parked one's).
- Retraction and doubt (§235, §236): the reserved `EventRetracted`, `EventDoubted` and
  `DoubtLifted` registered as skilj registers them (owned or not), each checked under the
  lock in `ProcessCommand` and `DryRunCommand` with skilj's typed rejections, and stored
  with the target's tags, its position tag and the target's type and owner. A snapshot's
  state passes over retracted events (see below).
- Deadlines: `ScheduleDeadline`, `CancelDeadline`, `FireDueDeadline` and `RetryDeadline`,
  declared on a bounded context (`:deadlines`, `:deadline-cancels`), with skilj's cursors,
  deterministic ids, recurrence and missed run policies, firing claims, the cancel's
  backlog holding back what it may still cancel, retry with skilj-retry's default policy
  and parking. A row whose command type this engine doesn't declare waits for an instance
  that does. The deadline's payload is stored as the schedule wrote it, as skilj stores it.
- Cross-context routes, declared on the source bounded context (`:routes`): skilj's
  cursor, advisory lock, client id, idempotency key and causation id, start-from seeding,
  backoff that holds the route back, and parking past the retry policy. A route whose
  target command type this engine doesn't declare waits for an instance that does.
- Payload limits (`SetPayloadLimits`, §238): every write path refuses a payload over the
  bounded context's limit (`payload_too_large`) and logs one over its warning threshold,
  at most once a minute per type.
- Scoping tags: re-registering a type with changed plain tag mappings derives the tags of
  its pending proposals and parked deliveries again, as skilj's upserts do.
- The GraphQL surface (skilj-graphql), on graphql-java: `BuildSchemaForCaller` (the root
  fields each caller's grants reach, one object type per readable projection, the
  anonymous caller's view and its refusal to introspect), bearer JWTs verified against an
  identity provider's JWKS, and async-graphql's answer and error shapes. Checked caller by
  caller against the Rust demo server (`scripts/graphql-conformance.sh`): the schemas, the
  answers, the events each side writes and the registrations it stores. Served:
  - roles and access: `CreateSuperadmin` (with the bootstrap secret), `CreateRole`,
    `RevokeRole`, `SetRoleIdentitySubjectKey`, `GrantRoleAccessMapping`,
    `RevokeRoleAccessMapping`, capabilities and their delegation, the access trail
    (`RecordAccessEvent`, `CapabilityHistory`) and `CapabilityOverview`;
  - `ListBoundedContexts`, `AddBoundedContext`, `ArchiveBoundedContext`,
    `DeleteBoundedContext` (with the trail and the blob deletion queue), `SetPayloadLimits`;
  - the four token kinds and `RevokeToken`;
  - `RegisterEventType`, `RegisterCommandType` and `RegisterProjection` with skilj's checks
    in skilj's order, including approval policies and reserved type names (a new sync
    projection over existing events needs its fold, so this engine must declare it);
  - `CreateBoundedContextFromTemplate` and `ResyncBoundedContextFromTemplate`, a tenant
    dispatched to its template's declaration in process, over REST and over GraphQL;
  - `QueryEvents`, `CountEvents`, `SearchFetchedTags`, `InspectEvent`, `FetchCommands`, with
    sensitive fields decrypted and private fields redacted per grant;
  - `AuthoriseCommandSubmission`, `SubmitCommandBatch`, `DryRunCommand`;
  - projections: the list, schemas, `QueryProjection` (with `waitForSequence`),
    `RebuildProjection`, `DiscardProjectionRebuild`;
  - a projection's subject key (`:subject-key`, skilj's `SUBJECT_KEY`,
    `SensitiveFieldsStayProtected`): the ciphertext in an instance's state decrypted, on
    `projection`, `projectionUpdates` and `_entities`, for a grant that can read sensitive
    fields or the Role that is the subject, under the key of that namespace and the instance
    key only; an undeclared, reserved or forgotten subject's state stays encrypted;
  - private field grants (grant for an event or a command, revoke, list);
  - `ForgetSubject`; parked deliveries listed (scoped like skilj), discarded and retried
    (`RetryParkedDelivery`: an external event, a command trigger, a cross-context route's or a
    deadline's command sent again under its redrive identity, a failure recorded on the row);
    `ListMasterKeys`, `RotateMasterKey` and `AssignEncryptionKey` (checked against
    skilj-core's own rotation and assignment by `scripts/encryption-interop.sh`);
  - command approval: `ListCommandProposals`, `ApproveCommand`, `RejectCommand`;
  - subscriptions over a WebSocket on `GET /graphql` (served on http-kit), with
    async-graphql's `graphql-transport-ws` and `graphql-ws` protocols, skilj's
    `connection_init` authentication and close codes, and at most 100 per connection:
    `CreateAllEventsSubscription`, `CreateEventTypeSubscription` (with filters),
    `CreateProjectionSubscription` and `DeliverProjectionUpdates`, `DeliverToSubscriptions`
    (each event in order, once, rendered for the grant of the moment).
- skilj-graphql's request limits (`GraphqlLimits`, §72), with skilj's defaults and the engine's
  `:graphql-limits` over them: a `POST /graphql` body over `max_request_body_bytes` answered 413
  before authentication, and a websocket message over it closing the connection; the
  expensive-field budget (`EXPENSIVE_FIELDS`, aliases and fragment spreads each counted,
  `query_too_expensive`) with its bounded walk refusing fragment bombs and cycles
  (`query_too_complex`); async-graphql's complexity and depth limits, measured as
  async-graphql measures them; and the websocket's subscriptions per connection,
  `connection_init` timeout and ping interval. Checked against the Rust demo server's answers
  (`scripts/graphql-conformance.sh`), which also compares the `content-type` skilj answers
  with (`application/graphql-response+json`).
- The `FederatedSubgraph` (skilj-graphql's `FederationOptions`, docs/architecture.md §194,
  §275): `:graphql-federation {:prefix :publish}`, an invalid prefix refused
  (`invalid_federation_options`) before connecting and an unpublishable bounded context
  logged. Types and root fields named under the prefix, the expensive-field budget with them;
  projection types keyed by `projectionKey` (reserved without federation too) and `_entities`
  resolved per caller, grouped by projection and capped at `:max-events-per-read`; `_service`
  alone answered with the published description to anyone, within depth 3 and complexity 4, and
  next to other fields with the caller's own schema; `skilj/federation-sdl`. The description is
  byte for byte skilj's: checked against its recorded fixtures (`test/skilj/federation_test.clj`)
  and, with the schemas and answers, against the Rust demo server as a subgraph
  (`scripts/graphql-conformance.sh`).
- Command approval (§221): a submission of a type with an approval policy - in process,
  over REST or over GraphQL - is stored as a pending proposal (`ProposeCommand`, its payload
  encrypted like a command's, one per idempotency key), approved (claimed, decided as the
  proposer, recorded) or rejected by an admin, and expired at its deadline
  (`ExpireCommandProposals`, when proposals are read or decided).
- Blind tags (`BlindTag`, `TagMapping.blind`, §205-§209): declared on a bounded context
  (`:blind-tags`) and hashed as skilj hashes them (HKDF-SHA256 per constraint, HMAC-SHA256
  of the normalized value, generations wrapped), on every write path, in tags and
  consistency queries alike. Startup refuses a changed normalizer version, a different
  key or a missing generation (`blind_normalizer_changed`, `blind_index_key_changed`,
  `blind_index_key_not_configured`), records the constraints (`blind_tag_key_in_use`),
  and rotates them to a new key (`:previous-blind-index-keys`). Under the lock, a command
  hashed before a rotation is sent back once (`blind_tags_rotated`). Registrations keep a
  key blind everywhere (`blind_tag_mismatch`, `invalid_blind_tag_mapping`); `ForgetSubject`
  erases the hashes of a blind tag erased with its subject; tenants get their template's
  blind tags under their own keys; GraphQL looks a value up by its plaintext
  (`blind_tag_lookup_not_granted`). The hashes, fingerprints, registration, rotation and
  erasure are checked against skilj-core's own code (`scripts/encryption-interop.sh`).
- Blobs, the claim check (§239): `BlobField` declared on event and command types
  (`:blob-fields`, and `blobFields` over GraphQL) with skilj's checks
  (`blob_field_problems`, a subject never changed or dropped, a blob field may be private),
  `UploadBlob` and `ReadBlob` in-process and as `BlobTransfer` and `TokenBlobTransfer`
  (skilj-rest's `POST /v1/blobs/{boundedContext}` and `GET /v1/blobs/{boundedContext}/{id}`:
  writing tokens and Roles holding `blob-upload`, downloads through event read tokens and
  readable records, a refusal answered as absence). Every write path checks each reference
  under the write lock (`blob_reference_invalid`) and records it (`ReferenceBlob`); pending
  proposals and parked deliveries pin what they name (`PinBlob`); a collection pass once a
  minute releases dead pins (`ReleaseBlobPin`), deletes orphans (`CollectBlobs`) and removes
  deleted blobs' bytes (`RemoveBlobBytes`), those of deleted bounded contexts too. A subject
  blob is sealed in frames under the subject's data key and erased by `ForgetSubject`;
  GraphQL lists a rendered payload's `blobs`. The bytes are kept in skilj's
  `PostgresBlobStore` table, or a `BlobStore` of the application's. Its `bytes` column is
  `STORAGE EXTERNAL` (docs/architecture.md §279): provisioned so, and set so at startup on a
  context that predates it, changing only the column's metadata, as skilj's
  `ensure_blob_tables` does. A download's
  access check reads the records of a page of 100 references together, as skilj's
  `blob_access_for_mapping` and `blob_access_for_token` do. Checked against skilj-core's own
  upload and read (`scripts/encryption-interop.sh`) and against the Rust demo server's REST and
  GraphQL answers; skilj's preflight finds the contexts skilj-clj provisions or patches up to
  date (checked by hand on PostgreSQL 17 and 19).
- `config.idempotency_key_retention`: recorded idempotency keys, of commands and of external
  messages, deleted after the retention (`:idempotency-key-retention`, 48 hours, or kept
  forever), and resolved deadlines after skilj's deadline retention (30 days), in every
  bounded context, batched and timed as skilj does it.
- Summaries, skilj's snapshots (`Summary`, `SummaryState`, `FoldSummaries`, §202): declared on
  a bounded context (`:snapshots`) and read through snapshot items (`QueryItemMapping.snapshot`,
  one item per value a list field derives), with decide handed each state brought up to the
  command's read and, on a conflict, up to the lock. Stored as skilj stores them
  (`snapshots`, `snapshot_progress`, `snapshot_partition_progress`, the every-value version
  marker), folded in the background by skilj's chunked catch-up - partitioned too - and shared
  with skilj instances both ways; a row at another version is refolded from the value's
  history. Retractions are passed over, a state holding an event retracted since is refolded,
  in a read and in catch-up, and a command a retraction reaches between its read and the lock
  goes back to its read (`snapshot_retracted_meanwhile`); doubts leave a state as it is.
  `InspectSnapshot` over GraphQL, with the owner scope failing closed. Checked against the Rust
  demo server: rows each side folds decide the other's commands (`scripts/interop-with-rust.sh`),
  and `inspectSnapshot` answers alike (`scripts/graphql-conformance.sh`). The older form, a
  summary named beside decide(), isn't offered: no skilj-clj command type predates snapshot
  items.
- Upcasting as skilj has it (`upcast_payload`, docs/architecture.md §33, outside the spec):
  `skilj/upcast-payload` and `skilj/upcast` run an application's chain of steps over a
  payload written under an older schema version (`[:metadata :version]`). Nothing is stored
  or registered.
- The master keys' background lifecycle (`RotateMasterKey`'s rewrite, `RetireMasterKeyVersion`,
  `DeleteMasterKey`, docs/architecture.md §230), as skilj's `master_key_tick` runs it each
  check interval (`:master-key-rotation`): a provider version past the recorded one recorded
  (`adopted` at startup and first use, `external` for a rotation made elsewhere), a scheduled
  rotation (`:every`) once the rewrap is done, every data key behind the version in use
  rewrapped in batches under skilj's per-context lock, with the assignment epoch guarding the
  rewrap's end, data keys no key unwraps marked `unreadable_since` and cleared when they read
  after all, the versions below retired after `:retire-after` (at once for
  `retireImmediately`, never for a key skilj didn't create), data keys a context left under a
  retiring key tried once more, and a bounded-context key nothing uses deleted after its
  grace (at the provider when skilj created it), each with skilj's trail event. Checked
  against skilj-core's own rewrap and retirement, each after the other
  (`scripts/encryption-interop.sh`).
- Startup's check of the stored data keys against the key provider (`check_encryption_keys`
  and `check_data_key_wraps`, docs/architecture.md §230), before the default key's version
  is recorded in use: every bounded context's data keys refused when a key the engine doesn't
  know wrapped one (`encryption_key_provider_changed`), when a key with the right name
  unwraps none of the newest five it is recorded on there (`encryption_key_material_changed`:
  a key file recreated at its path), or when data keys from before key providers are stored
  and no legacy master key reads them (`encryption_legacy_master_key_required`,
  `encryption_legacy_master_key_changed` when it unwraps none of the newest five). Only a
  refused ciphertext counts against a key; one under a retired version doesn't, a provider
  that doesn't answer is logged, and each key is checked once per start.
- The legacy master key (`legacy_encryption_master_key`, docs/architecture.md §230,
  `:legacy-encryption-master-key`): data keys stored before key providers, wrapped by a raw
  master key with their own nonce, read with it (never cached) and rewrapped with the
  provider by the background rewrap. Checked against skilj-core's own legacy wrap and its
  rewrap, each side reading what the other rewrapped (`scripts/encryption-interop.sh`).
- The Vault Transit key provider (`VaultTransitProvider`, docs/architecture.md §230, §246,
  §250): `skilj.vault/vault-transit-provider` and `vault-transit-provider-from-env` (`VAULT_ADDR`,
  `VAULT_TOKEN` or `VAULT_TOKEN_FILE`, `VAULT_NAMESPACE`), a mount, a namespace and an HTTP client
  of one's own. Both constructors validate the initial key name (1 to 64 ASCII letters, digits,
  `-` or `_`) and `:mount` (after trimming leading and trailing `/`, one or more `/`-separated
  segments of 1 to 64 `[A-Za-z0-9_.-]+` characters excluding `.` and `..`), refusing invalid
  values with `:encryption-key-provider-refused`. It uses Transit's batch `encrypt` and `decrypt`, and batch `rewrap` with
  `partial_failure_response_code`. Refusals are told apart as skilj does: a per-item error, or
  a 400 saying `encryption key not found`, is the key refusing the data key (retired for
  "too old"); any other 400, a 403 or a 404 is Vault refusing the request; a 5xx, a 429 or no
  answer is unavailable. A context's own key is created only after a 404 on reading it,
  retired with `min_decryption_version` and deleted with `deletion_allowed`. The rewrap
  batches as skilj's does (§246): data keys already under the target key go through its
  `rewrap`, so with Vault they never leave it, and the others are unwrapped in one batch per
  key and wrapped in one batch. Checked against Vault 1.17 and OpenBao 2.1.0 in containers
  (`test/skilj/vault_test.clj`), and against skilj-core's own provider on the same Vault,
  each side reading what the other wrapped, rotated, rewrapped, moved and retired
  (`scripts/encryption-interop.sh`).
- The S3 blob store (skilj-blob-s3's `S3BlobStore`, docs/architecture.md §239):
  `skilj.s3/s3-blob-store` and `s3-blob-store-from-env`, on S3 or anything S3-compatible.
  Objects are keyed (`<prefix>/<bounded context>/<blob id>`, encoded as object_store's
  `Path`), addressed (path style unless virtual-hosted, `us-east-1` by default) and signed
  (SigV4, with the payload's SHA-256) as object_store does it, from the same `AWS_*`
  variables; an upload goes up in object_store's 10 MiB parts, aborted when it fails or
  passes the limit, and requests are retried as object_store retries them. Checked against
  object_store's signing vectors, against S3Mock 4.11.0 and Versity Gateway v1.12.0 (which
  checks signatures) in containers (`test/skilj/s3_test.clj`), and against skilj-blob-s3
  itself on the same bucket, each side reading what the other uploaded, plain, sealed for a
  subject and in parts, and an erasure ending both sides' reads
  (`scripts/encryption-interop.sh`).
- A projection's required capability (`Projection.requires_capability`), declared in code
  (`:requires-capability`): stored on registration, applied to the live projection at once
  when it changes, also when a rebuild is staged, and refused when it isn't a valid name
  (`invalid_capability_name`).
- `AgentToolCall` (docs/architecture.md §263): command types marked `:agent-callable`
  (`agent_callable`, with `:description` and `:rejection-kinds`) served as MCP tools at
  `POST /v1/mcp` with `start!`'s `:agent-endpoint`, to a Role's JWT or a `CommandToken`,
  submitted through the same checks as `submitCommand` and `POST /v1/commands/trigger`:
  `OnlyMarkedCommandTypesAreTools`, a tenant's under its own name, and
  `SameAuthorisationAsDirectSubmission`. Startup refuses a marked type that can't be a tool
  (`agent_tool_refused`). With the endpoint's `:url` (`agent_endpoint_url`, refused as skilj
  refuses it, with the stricter port and host checks under Known deviations) it serves the OAuth protected-resource metadata and accepts only JWTs issued
  for that URL. Checked against the Rust demo server's endpoint, status, headers and body
  text (`scripts/agent-conformance.sh`).
- The read-only MCP server for debugging (skilj's `skilj::mcp::run`, docs/architecture.md §262,
  outside the spec): `skilj.mcp/run` serves an application's own declarations over stdio, with
  `list_bounded_contexts`, `describe_bounded_context`, `read_events`, `command_history` (the
  declared consistency query, snapshot items and blind tags, a blind tag derived only as stored,
  checked with startup's reading check on every call), `replay_command` (`DryRunCommand`,
  refused for a sensitive command type or history, and for a blind tag it can't derive; an
  accepted decision whose events would be encrypted shows none) and `reconciliation_state` (the
  doctor's errors and warnings, and its preflight's verdict). Every connection read only, every
  payload redacted as skilj redacts it, the database password scrubbed from everything sent,
  and `mcp agent-tools`. Checked case by case, byte for byte, against the Rust demo's `mcp`
  binary on one database (`scripts/mcp-conformance.sh`), `reconciliation_state` before and
  after the stored types are changed to disagree with the declarations.
- The doctor (skilj's `SkiljBuilder::doctor`, docs/architecture.md §259, outside the spec):
  `skilj.doctor/doctor` and the `run` front end, never writing. Without a database, every
  refusal `start!` makes of the config (collected, `start!` throwing the first, as skilj's
  `refusals()`), every problem of every declaration (`registration_checks`'
  `event_type_declaration_problems` and the rest, field by field, in skilj's order), approval
  deadlines, and the warnings (`command_reads_nothing`, `command_tag_unmatched`,
  `encryption_master_key_not_configured`). With one, each declared type through startup's
  decision against the stored one (§101, §102, §104, archived contexts, every
  incompatibility named), projections (`skipped_no_access` for an event type nothing
  registers, §103), the stored blind tags and data keys with the reading halves of startup's
  checks, and the preflight. skilj's findings, codes, messages, hints and guides, as text and
  as JSON laid out as skilj's.
- skilj's warnings for a slow command (`slow_command`, docs/architecture.md §203, outside the
  spec): the read before the lock, the first decide and a decide again under the lock, timed as
  skilj times them, logged over `:slow-command-read-warning` (250 ms) and
  `:slow-command-decide-warning` (10 ms), at most once a minute per command type and kind with
  the count in between. Timed where skilj's command batcher times them (GraphQL, REST triggers,
  the agent endpoint, parked delivery retries) and on in-process `submit!` and `trigger!`; not
  a deadline's, a route's or an approval's command, as in skilj.
- Secrets (skilj-core's `secrets` and its `put_secret_value` and the rest, docs/architecture.md
  §211, outside the spec): `put-secret-value!`, `fetch-secret-value!`, `revoke-secret!`,
  `grant-secret-access!`, `revoke-secret-access!`, `active-secret`, `active-secrets` and
  `secret-needs-refresh?`, in-process, as skilj has them in its library with no GraphQL or REST
  surface. Each version is sealed in `secret_versions` under a data key of its own (subject key
  `secret`, subject value `<name>#<version>`), provisioned in the version's transaction; a new
  version rotates the old one and destroys its key in the same transaction, as a revocation
  does; skilj's advisory lock serializes the changes of one secret; a fetch checks the Role's
  grant before it looks the secret up, with no admin override, and records itself on the
  version (`last_read_at`, `last_read_by`). Names, statuses, refusals and messages are skilj's
  (`secret_name_invalid`, `secret_not_active`, `secret_access_not_granted`,
  `secret_grantee_invalid`). A `SecretValue` prints as `#<SecretValue>`, JSON can't serialize
  it, and closing it overwrites its characters, where skilj's has no `Debug`, `Display` or
  serde and is zeroized on drop. Checked against skilj-core's own functions on one database
  (`scripts/encryption-interop.sh`): each side fetches what the other stored, granted, rotated
  and revoked, both list the same metadata, and skilj's change of a secret waits for the lock
  skilj-clj holds on it.
- Local mode (skilj's `skilj::local`, docs/architecture.md §216, §224-§226, §259, §266, outside the
  spec): `skilj.local/start!`, `start-existing!`, `shutdown!`, `running-database-url`,
  `config-from-env` (`SKILJ_LOCAL_DATA_DIR`, `SKILJ_LOCAL_PORT`, `SKILJ_LOCAL_DATABASE`,
  `SKILJ_LOCAL_CLEANUP`) and the file helpers, with skilj's errors and messages. The data
  directory, `<data_dir>.pgpass` (256 random bits, owner-only, narrowed when found readable),
  the turn on `<data_dir>.lock` and `<data_dir>.keys.json` are skilj's; the cluster is
  initialized with postgresql_embedded's `initdb` arguments and started with its `pg_ctl`
  ones, on 127.0.0.1 with fsync on. Releases are pinned per major (19.0.0, 18.6.0 for a data
  directory created on 18, any other major refused), installed as postgresql_embedded installs
  them: the release by its tag on GitHub, its archive verified against the `.sha256` (failing
  closed before downloading the archive when the checksum asset is absent), unpacked beside the
  install (rejecting absolute, root-escaping, root-targeting, and chained symbolic-link escapes,
  and refusing to traverse symbolic-link ancestors or overwrite symbolic links for directories,
  regular files, symlinks, or hard links) and renamed into `~/.theseus/postgresql/<version>`; the UTC time zone is
  checked by the build's layout. A start never stops a server it didn't start (`:in-use`, with
  the stop command), takes its turn, cleans up only what it made, and `:cleanup` removes only
  what the backend made; as root, the system's Postgres runs as the `postgres` user
  (`SKILJ_LOCAL_PGBIN`, scram-sha-256 and peer, never trust, symbolic links refused). The
  doctor's and the debugging MCP server's `--local`, and the wallet example's. Checked with
  skilj's own local mode tests, ported (`test/skilj/local_test.clj`), against the Rust demo
  server's `--local` and `mcp --local` on the same data directories, each creating, starting,
  refusing and waiting for the other (`scripts/local-mode-interop.sh`), and as root in a
  container, both sides (`scripts/local-mode-root.sh`).
- skilj's message-broker bridges (skilj-kafka, skilj-amqp and skilj-nats, docs/architecture.md
  §165, outside the spec) need no port. They talk to skilj only over skilj-rest's routes, through
  skilj-bridge, and run against skilj-clj as they are. Checked with the bridges' own code against
  the Rust demo server and skilj-clj on one database (`scripts/bridge-conformance.sh`), with a
  fake broker in place of the real one. The check covers each bridge's `dispatch_inbound_message`
  with its bodies, idempotency keys and dedupe watermarks, redeliveries included; skilj-bridge's
  batches, with `batch_too_large` halving one; parked-delivery reports and their permanent
  refusals; blob offload; and the outbound cycle, plain, partitioned, with a failing broker,
  with a token for another type and in another epoch. Both servers answer alike, and each
  stores the same events, parked deliveries and read cursors.
- skilj's tools that talk to a deployment need no port either (outside the spec). skilj-tui
  (docs/architecture.md §11) is a GraphQL client. skilj-inspector (§14) reads the database
  directly, and so does `skilj-inspector mcp` (§262). skilj-temporal (§34) reads over skilj-rest's
  routes through skilj-bridge. Each was checked with its own code against the Rust demo server
  and against skilj-clj, each alone on a database of its own, after the same writes
  (`scripts/tools-conformance.sh`):
  - skilj-tui's screens, step by step through every tab: live events, querying events with
    their stances and blob downloads, commands submitted, refused and off the schema,
    projections, and parked deliveries retried, failing again and discarded. It was checked
    directly and, with `--graphql-prefix`, against each as a federation subgraph.
  - skilj-inspector's console screens, every bounded context as `skilj_core` decodes it, and
    the answers of its database-only MCP tools.
  - skilj-temporal's `poll_once` and `run_until` against a Temporal test server: the workflows
    started and signalled, a signal retried until its workflow exists, a token for another
    type refused, and the read cursors left behind.

  Both deployments showed the same.
- The bounded-context upgrade and the upgrade preflight (skilj's `upgrade_bounded_context`,
  `preflight::inspect` and `preflight::migrate`, docs/architecture.md §158, §159, §249 and §256,
  outside the spec): `start!` patches every bounded context in the database with skilj's
  patches, in skilj's order and with skilj's SQL, so one an older skilj provisioned, back to
  v0.0.1, reaches the current shape with its rows rewritten as skilj rewrites them (the tag
  dictionary, the source content scrub, the parked delivery dedupe, the idempotency key
  rescope and the scoping tags); builds the indexes of §256 concurrently, refusing duplicate
  open proposals (`schema_upgrade_required`); and then sets up the access trail and records
  the level, as `build()` does. A losing race to create an object runs the sequence again
  under skilj's advisory lock. The worker brings a context an older instance created later up
  to date on first touch (§200) and builds leftover concurrent indexes every minute.
  `skilj.preflight/inspect` reports what startup would change, in one REPEATABLE READ, READ
  ONLY snapshot retried for a context deleted meanwhile; `migrate!` takes a lock timeout;
  `:schema-changes :refuse` is `SchemaChanges::Refuse`. The doctor's and the debugging MCP
  server's preflight is this inspection. Checked against skilj's own: its v0.0.1 fixture upgraded
  to a fresh context's shape (`test/skilj/upgrade_test.clj`); and with
  `scripts/upgrade-conformance.sh`, skilj's `preflight::inspect` and skilj-clj's report alike
  (JSON, exact counts and text) on old, refused and empty databases, the same old contexts
  upgraded by the Rust demo server and by skilj-clj dump alike (`pg_dump`, schema and rows),
  and both runtimes starting at once on old contexts finish and leave them up to date, on
  PostgreSQL 17 and 19. The SQL and fixtures copied from skilj are kept identical by
  `scripts/check-sql-in-sync.sh`.
- Reads in process as a caller (outside the spec's surfaces, which skilj serves over GraphQL and
  REST only; skilj has no in-process reads). `skilj.core`'s `events`, `projection`,
  `subscribe!` and `read-blob` read what is stored, as code that owns the data. Named with a
  caller, the same reads are checked and answered as skilj's surfaces answer them, through the
  same code:
  - as a Role (`{:role-id ..}`, `{:external-subject ..}` or `{:jwt ..}`, looked up at each
    read): `query-events` and `count-events` (`QueryEvents`, `CountEvents`), `query-projection`
    (`QueryProjection`, with its required capability, owner scope, subject key and
    `wait_for_sequence`), `subscribe!` with `:as` (`CreateAllEventsSubscription`,
    `CreateEventTypeSubscription` and `DeliverToSubscriptions`: checked when subscribed, the
    grant read again with each batch, and the subscription ended once it is gone or the
    caller's JWT has expired), and
    `read-blob` with `:as` (`BlobTransfer`);
  - with an event read token's credential: `fetch-events`, `consume-events`,
    `acknowledge-events!`, `search-used-tags` (`EventFetch`) and `read-blob` with `:credential`
    (`TokenBlobTransfer`).

  Payloads are rendered for the grant, refusals carry skilj's code and message, and a blob a
  caller may not read is absent. Checked against the GraphQL and REST answers to the same
  callers (`test/skilj/caller_reads_test.clj`).
- `ConsistencyQueryIsWellFormed`, refused at start as skilj's `build()` refuses it
  (`invalid_consistency_query`), and a snapshot keyed by a blind tag erased with its subject
  (`blind_snapshot_conflict`).
- The `derive_tags` number rule, checked against recorded serde_json output
  (`test/skilj/serde_numbers.tsv`).

## Not yet

- `ApplyTemplateRegistrations` on `ResyncBoundedContextFromTemplate` does not yet keep a
  tenant projection's existing non-null `requires_capability` and `owner_tag_key`
  backfill-only on resync (added upstream in `SkilJ#334`).
- `ReconcileProjectionAtStartup` does not yet retain stored projection
  `requires_capability` and `owner_tag_key` protections when the process declaration
  omits them, and `skilj-clj` does not yet match `SkilJ#334`'s stored projection
  `owner_tag_key` and `requires_capability` enforcement on reads and folds.

## Known deviations

- A GraphQL subscription reads the event store itself, from the last sequence it delivered,
  whenever a `skilj_events` notification arrives (or each second). So it never falls
  behind and is never closed with `subscription_lagged`, where skilj's in-memory broadcast
  closes a subscriber that lags. A revoked grant ends a subscription at its next read
  (within a second), and a revoked Role closes the connection within five seconds, where
  skilj reacts to the revocation notification at once.

- A bare `-0` in a payload is read as `0`, where the spec says `-0.0`. skilj-clj never
  writes a bare `-0`, so only a hand-written JSON payload could reach it.
- Over REST, parking a failed delivery of a type with sensitive fields is refused
  (`unsupported`), where skilj checks the subjects' keys.
- On http-kit, a blob upload more than 1 KiB over `:max-blob-bytes` (or 8 MiB, whichever is
  more) is cut off by http-kit with a plain 413, where skilj answers `blob_too_large`. Below
  that the route refuses it with `blob_too_large` itself.
- On http-kit, a websocket message over `max_request_body_bytes` closes the connection with
  1009 (message too big); how skilj's axum socket ends it isn't compared. A `POST /graphql`
  body more than 1 KiB over the limit (and over 8 MiB and the blob limit) is cut off by
  http-kit with its own plain 413, where skilj answers `request body exceeds N bytes`.
- The `/v1/*` JSON POST routes and `POST /v1/mcp` share http-kit's server-wide `:max-body`
  caveat with `POST /graphql`: http-kit buffers up to `:max-body` (at least 8 MiB, or
  `:max-blob-bytes` + 1 KiB when larger) and cuts off bodies above it with its own plain
  413. Below `:max-body`, each route caps stream reads at 2 MiB and answers axum's
  `"Failed to buffer the request body: length limit exceeded"` message.
- `POST /v1/events/external/batch`, `POST /v1/commands/trigger/batch`, and
  `POST /v1/parked-deliveries` authenticate bearer credentials in Postgres before parsing
  the JSON body (rejecting unknown credentials with 401 and disallowed or inactive tokens
  with 403 without parsing), where `skilj-rest` runs `axum::Json` before `resolve_token`.
- The S3 blob store fetches only static credentials itself, from its config or the `AWS_*`
  variables. object_store's `from_env` also finds a web identity, ECS container credentials
  and the instance metadata service, and reads its server-side encryption, request payer,
  S3 Express and unsigned payload settings; skilj-clj takes other credentials through a
  `:credentials` function and doesn't send those settings.
- A JSON Schema is checked against its draft's meta-schema with networknt's validator, where
  skilj uses the `jsonschema` crate; unusual schemas may be judged differently.
- In the debugging MCP server, an exception thrown by the application's code answers
  `<tool> threw <exception>` where skilj answers a caught panic. Its `--local` with no server
  running says to start the application in local mode first, where skilj's says `cargo run`.
- The doctor checks no grant: skilj-clj registers as the system, with no reconciliation role,
  so nothing is `skipped_no_access` for want of one, and skilj's notes on grants not checked
  aren't given. Its preflight is the database's inspection, skilj's `preflight::inspect`
  ported, without the builder preflight's preview of each registration: the report's
  `registrations` is empty, where skilj's lists each type's outcome (`registered`, `updated`,
  `rebuild_staged`, `kept_newer` and the rest); the doctor's findings cover the same
  registrations. There is no `configure` step to fail (`configuration_failed`), and no
  `invalid_pool_size`. Without `DATABASE_URL`, local mode's settings are checked only when the
  config names no database either (or with `--local`, which checks local mode's data whatever
  the config names). Two different declarations under one
  name are `duplicate_registration` for the doctor and refused by `start!`, where skilj's
  builder keeps the last.
- The `missedOccurrencePolicy` of an unscheduled event type is null over GraphQL; skilj
  answers it with an "invalid item for enum" error (a bug in skilj).
- Local mode unpacks a PostgreSQL release with paths longer than 100 bytes in full, where
  postgresql_archive 0.22 names each file from its tar header alone and cuts them short (69
  files of the 19.0.0 build, Python modules and server headers among them). The server runs
  from either install, and each runtime uses whichever is in `~/.theseus/postgresql`. During
  extraction, `untar!` refuses symbolic-link directory ancestors (for example, an entry `a/x`
  following an earlier symbolic link `a -> b`) so archive extraction never traverses symbolic
  links.
- Local mode takes its turn on `<data_dir>.lock` with util-linux's (or BusyBox's) `flock`
  command, a child process holding the lock, since JDK 17 can't call `flock(2)`, which skilj's
  `File::lock` uses and Java's `fcntl` locks don't meet on Linux. Without the command on the
  `PATH` it falls back to Java's lock, logging on Linux that skilj won't see it; on macOS
  `fcntl` and `flock` locks are expected to meet, as on the BSDs (not checked), and on Windows
  both use `LockFileEx`. A wait for the turn polls the child's output, where skilj tries the lock every
  50 ms. A server still up when the JVM exits is stopped by a shutdown hook, as dropping skilj's
  handle stops it, and `.close` on the handle is `shutdown!`.
- `doctor --local` listens for interrupts with the JVM's signal handlers (`sun.misc.Signal`) and
  puts back the ones before it once its server has stopped, where skilj's tokio listeners stay
  installed; an interrupt after that ends the JVM as usual.
- The bounded-context upgrade runs the contexts one after the other, where skilj's `build()`
  runs sixteen at a time. And the upgrade that lost a race to create an object runs the
  sequence again under the context's lock up to 100 times, where skilj stops at ten: on a
  v0.0.1 context two skilj-clj instances starting together needed up to ten, as the lock
  holder catches up and reaches the next object second again. Each loss is the other's
  progress, and the other waits for the lock once it loses, so the losses stay bounded.
- skilj-clj adds `registered_by_version` the first time it registers in a context an older
  skilj made, whether or not it has an application version; skilj adds it only for an
  instance with one (§104). Either way the inspection calls a missing one lazy.
- On `retryParkedDelivery` (`src/skilj/graphql/parked.clj`), a corrupt row whose required
  per-kind `target_bounded_context`, `target_command_type`, or `access_token_id` column is
  null answers `database_error` (`"a record this request needed no longer exists"`,
  recorded on the row), where `skilj` (`#330`) answers `invalid_parked_delivery_request`
  (decoding errors on `request_json` already answer `invalid_parked_delivery_request` and
  are recorded on the row).
- `key-file-provider`'s `:create` publishes its fsynced `0600` temporary file via
  `Files/createLink` so concurrent startups never overwrite an existing key file. On
  filesystems without hard links (`vfat`, CIFS, some FUSE mounts), it falls back to a
  non-replacing `Files/move`, avoiding partial or torn files while sharing Rust
  `KeyFileProvider::create_file`'s existence-check-then-rename window there.
- `skilj.access/refetch!` caps JWKS HTTP responses at 2 MiB (2,097,152 bytes) via a
  `Content-Length` check and a bounded `HttpResponse$BodySubscriber` under a total
  10-second header-and-body timeout (`jwks-fetch-timeout`), failing closed with
  `:jwks-fetch-failed` on oversized, stalled, malformed, or non-object responses (and when
  `keys` is not an array), where Rust `skilj`'s `JwksCache::refetch` reads without a body
  cap.
- `:agent-endpoint` `:url` validation (`skilj.agent/options` and
  `skilj.agent/endpoint-refusals`) rejects ports outside `1..65535` (including port `0`),
  malformed or non-canonical IPv6 and numeric IPv4 literals, leading or trailing label
  hyphens, and non-LDH/underscore ASCII host characters (including `"`, both before and
  after `IDN/toASCII`), narrowing Rust `skilj`'s `url` crate (`url` 2.5.9 / `idna` 1.1.0
  `AsciiDenyList::URL`, which denies only `0x00..=0x20`, `0x7F`, and `"%#/:<>?@[\\]^|"`,
  allows `Hyphens::Allow`, and permits port `0`).
