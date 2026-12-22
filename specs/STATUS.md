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
- The `derive_tags` number rule, checked against recorded serde_json output
  (`test/skilj/serde_numbers.tsv`).

## Not yet

- **Every wire surface:** GraphQL (and `FederatedSubgraph`), REST, MCP (`AgentToolCall`).
  With them go `AuthoriseCommandSubmission` and `AuthoriseCommandTrigger`; the token rules
  (`CreateExternalEventToken`, `CreateDirectCreationToken`, `CreateCommandToken`,
  `CreateEventReadToken`, `RevokeToken`, `AccessTokenStartsActive`); `FetchEvents`,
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
- **Event creation other than by a command:** `CreateExternalEvent`,
  `CreateExternalEventBatch`, `CreateDirectEvent`, `CreateSystemEvent`,
  `SkipMissedOccurrences`.
- **Summaries and snapshots** (`FoldSummaries`, `InspectSnapshot`), retraction and doubt,
  **command approval** (`SetCommandApprovalPolicy` through `ExpireCommandProposals`),
  **deadlines** (`ScheduleDeadline` through `RetryDeadline`), cross-context routes and
  parked deliveries, dry runs and command batches (`DryRunCommand`, `DryRunTriggerCommand`,
  `SubmitCommandBatch`, `TriggerCommandBatch`), upcasting.
- **Bounded context administration** beyond creating the contexts an application declares:
  `ListBoundedContexts`, `ArchiveBoundedContext`, `DeleteBoundedContext` and templating.
- A projection's owner tag key and required capability are stored, not enforced.

## Known deviations

- A bare `-0` in a payload is read as `0`, where the spec says `-0.0`. skilj-clj never
  writes a bare `-0`, so only a hand-written JSON payload could reach it.
