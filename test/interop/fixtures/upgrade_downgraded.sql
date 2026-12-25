-- A bounded context freshly provisioned with the wallet types, put back into the
-- states older skilj releases left, with rows for each patch that rewrites them.
-- @SCHEMA@ is its schema, @CONTEXT@ its name. Used by test/interop/upgrade_conformance.clj.
--
-- §275 scoping tags: the child tables, their triggers and the tags columns gone.
DROP TRIGGER command_proposals_sync_tags ON @SCHEMA@.command_proposals;
DROP TABLE @SCHEMA@.command_proposal_tags;
ALTER TABLE @SCHEMA@.command_proposals DROP COLUMN tags;
DROP TRIGGER parked_deliveries_sync_tags ON @SCHEMA@.parked_deliveries;
DROP TABLE @SCHEMA@.parked_delivery_tags;
ALTER TABLE @SCHEMA@.parked_deliveries DROP COLUMN tags;
-- §56: no unique index on parked deliveries, and duplicates parked.
DROP INDEX @SCHEMA@.parked_deliveries_occurrence_key;
INSERT INTO @SCHEMA@.access_tokens (id, kind, secret, status, created_at, command_type_name)
  VALUES ('tok1', 'command', 'x', 'active', '2026-01-01Z', 'Deposit');
INSERT INTO @SCHEMA@.access_tokens (id, kind, secret, status, created_at, event_type_name)
  VALUES ('tok2', 'external_event', 'x', 'active', '2026-01-01Z', 'Deposited');
INSERT INTO @SCHEMA@.parked_deliveries (id, source, kind, identifier, access_token_id, target_bounded_context,
    target_command_type, request_json, error, attempt_count, first_failed_at, last_failed_at) VALUES
  ('p1', 'route:x', 'cross_context_route', 'e:1', NULL, '@CONTEXT@', 'Deposit', '{"wallet_id": "w1", "amount": 1}', 'boom', 1, '2026-01-01Z', '2026-01-01Z'),
  ('p2', 'route:x', 'cross_context_route', 'e:1', NULL, '@CONTEXT@', 'Deposit', '{"wallet_id": "w1", "amount": 1}', 'boom', 2, '2026-01-01Z', '2026-01-02Z'),
  ('p3', 'kafka', 'command_trigger', 'o:1', 'tok1', NULL, NULL, '{"payload": {"wallet_id": "w2", "amount": 3}}', 'boom', 1, '2026-01-01Z', '2026-01-01Z'),
  ('p4', 'kafka', 'command_trigger', 'o:1', 'tok1', NULL, NULL, '{"payload": {"wallet_id": "w2", "amount": 3}}', 'boom', 1, '2026-01-01Z', '2026-01-03Z'),
  ('p5', 'kafka', 'external_event', 'o:2', 'tok2', NULL, NULL, '{"payload": {"wallet_id": "w5", "amount": 5}}', 'boom', 1, '2026-01-01Z', '2026-01-01Z'),
  ('p6', 'kafka', 'external_event', 'o:3', 'tok2', NULL, NULL, '{"no_payload": true}', 'boom', 1, '2026-01-01Z', '2026-01-01Z'),
  ('p7', 'deadline:x', 'deadline', 'd:1', NULL, 'elsewhere', 'Deposit', '{"wallet_id": "w7", "amount": 7}', 'boom', 1, '2026-01-01Z', '2026-01-01Z');
INSERT INTO @SCHEMA@.command_proposals (id, command_type_name, payload, metadata_version, metadata_client_id,
    metadata_created_at, status, created_at) VALUES
  ('cp1', 'Deposit', '{"wallet_id": "w3", "amount": 4}', 1, 'c', '2026-01-01Z', 'pending', '2026-01-01Z'),
  ('cp2', 'Withdraw', '{"wallet_id": "w4", "amount": 2, "note": 1.5}', 1, 'c', '2026-01-01Z', 'rejected', '2026-01-02Z');
-- §37: idempotency keys keyed without the client.
ALTER TABLE @SCHEMA@.idempotency_keys DROP CONSTRAINT idempotency_keys_pkey;
ALTER TABLE @SCHEMA@.idempotency_keys DROP COLUMN client_id;
ALTER TABLE @SCHEMA@.idempotency_keys ADD PRIMARY KEY (command_type_name, idempotency_key);
INSERT INTO @SCHEMA@.idempotency_keys (command_type_name, idempotency_key, triggered_event_sequences, created_at)
  VALUES ('Deposit', 'k1', '{0}', '2026-01-01Z');
-- §240: no source content protection yet, a protected type's sources kept.
DROP TRIGGER protect_external_source ON @SCHEMA@.events;
DROP TRIGGER protect_existing_external_sources ON @SCHEMA@.event_types;
UPDATE @SCHEMA@.event_types
  SET private_fields = '[{"field": "amount", "kind": "own", "capability": null, "addressee_field": null}]'
  WHERE name = 'Withdrawn';
INSERT INTO @SCHEMA@.events (sequence, event_type_name, payload, metadata_type, metadata_version, metadata_client_id,
    metadata_created_at, tags, origin_kind, origin_source_content, origin_source_context) VALUES
  (0, 'Deposited', '{"wallet_id": "w1", "amount": 1}', 'Deposited', 1, 'c', '2026-01-01Z',
   '[{"key": "wallet", "value": "w1"}]', 'external_triggered', 'kept', 'kafka'),
  (1, 'Withdrawn', '{"wallet_id": "w1", "amount": 1}', 'Withdrawn', 1, 'c', '2026-01-01Z',
   '[{"key": "wallet", "value": "w1"}, {"key": "other", "value": null}]', 'external_triggered', 'scrubbed', 'kafka');
UPDATE @SCHEMA@.sequence SET next_value = 1;
-- §207, §256, §279 and the constraint checks: a registrations trigger gone, a
-- status check unvalidated, the sequence's key gone, the claim index still the
-- one it replaced, another index missing, and blob bytes compressed.
DROP TRIGGER event_types_change_bumps_registrations_generation ON @SCHEMA@.event_types;
ALTER TABLE @SCHEMA@.deadlines DROP CONSTRAINT deadlines_status_check;
ALTER TABLE @SCHEMA@.deadlines ADD CONSTRAINT deadlines_status_check
  CHECK (status IN ('pending', 'firing', 'fired', 'cancelled', 'parked', 'forgotten')) NOT VALID;
ALTER TABLE @SCHEMA@.sequence DROP CONSTRAINT sequence_pkey;
DROP INDEX @SCHEMA@.deadlines_claimable;
CREATE INDEX deadlines_due ON @SCHEMA@.deadlines (fire_at) WHERE status = 'pending';
DROP INDEX @SCHEMA@.encryption_keys_by_subject;
ALTER TABLE @SCHEMA@.blob_bytes ALTER COLUMN bytes SET STORAGE EXTENDED;
