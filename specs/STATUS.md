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
- `RegisterProjection`'s three outcomes, created, trivially reconciled and rebuild staged,
  and `RebuildProjection`, `DiscardProjectionRebuild`, the rebuild's catch-up and its
  promotion, including the paused live fold and `LIVE_FOLD_COMPATIBLE`
  (`:live-fold-compatible`). In-process, so without access checks.
- Async projection catch-up. Sync projection folds, including skilj's refusal of a write
  that consumes a sync projection the instance doesn't declare.
- Partitioned catch-up of async projections (`:partition-count`), sharing partitions with
  skilj instances.
- `QueryProjection`, in-process and without access checks.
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
- The `derive_tags` number rule, checked against recorded serde_json output
  (`test/skilj/serde_numbers.tsv`).

## Not yet

- **Every wire surface:** GraphQL (and `FederatedSubgraph`), REST, MCP (`AgentToolCall`).
  With them goes `AuthoriseCommandSubmission`; `FetchEvents`,
  `ConsumeEvents`, `AcknowledgeEvents`, `QueryEvents`, `CountEvents`, `InspectEvent`,
  `FetchCommands`, `SearchUsedTags` and `SearchFetchedTags`; and the GraphQL subscriptions
  (`CreateAllEventsSubscription`, `CreateEventTypeSubscription`,
  `CreateProjectionSubscription`, `DeliverProjectionUpdates`, `DeliverToSubscriptions`).
  In-process, events are read and subscribed to without access checks.
- **Roles and access:** `CreateSuperadmin`, `CreateRole`, `RevokeRole`,
  `GrantRoleAccessMapping`, `RevokeRoleAccessMapping`, capabilities and their delegation,
  the access trail (`RecordAccessEvent` and the rules around it), `BuildSchemaForCaller`;
  a command type's required role.
- **Sensitive and private fields:** `SensitivePayloads`, `ForgetSubject`, master keys
  (`ListMasterKeys` through `DeleteMasterKey`), `ProvisionEncryptionKey`, private field
  grants; blind tags. skilj-clj refuses to write a command or event of a type that
  declares any of these, and to change such a registration.
- **Blobs** (`UploadBlob` through `RemoveBlobBytes`, `BlobTransfer`, `TokenBlobTransfer`)
  and **payload limits** (`SetPayloadLimits`).
- **Summaries and snapshots** (`FoldSummaries`, `InspectSnapshot`), retraction and doubt,
  **command approval** (`SetCommandApprovalPolicy` through `ExpireCommandProposals`),
  **deadlines** (`ScheduleDeadline` through `RetryDeadline`), cross-context routes and
  parked deliveries, upcasting.
- **Bounded context administration** beyond creating the contexts an application declares:
  `ListBoundedContexts`, `ArchiveBoundedContext`, `DeleteBoundedContext` and templating.
- A projection's owner tag key and required capability are stored, not enforced.

## Known deviations

- A bare `-0` in a payload is read as `0`, where the spec says `-0.0`. skilj-clj never
  writes a bare `-0`, so only a hand-written JSON payload could reach it.
- Recorded idempotency keys, of commands and of external messages, aren't deleted after
  `config.idempotency_key_retention`. A skilj instance on the same database deletes them; on
  its own, skilj-clj recognises a redelivery for as long as the database keeps the record.
