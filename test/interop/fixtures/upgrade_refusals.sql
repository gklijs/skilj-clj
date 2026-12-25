-- What a preflight refuses or reports as unknown to it, made in a database with four
-- freshly provisioned bounded contexts (@WALLET@, @GONE@, @DUP@ and @FOREIGN@ their
-- schemas): a schema gone, duplicate open proposals blocking the required index, an
-- index of another definition under its name, a foreign and an invalid index, manual
-- changes, and two grants without history. Used by test/interop/upgrade_conformance.clj.
DROP SCHEMA @GONE@ CASCADE;
DROP INDEX @DUP@.command_proposals_open_idempotency;
CREATE UNIQUE INDEX command_proposals_pending_idempotency ON @DUP@.command_proposals
  (command_type_name, metadata_client_id, idempotency_key) WHERE status = 'pending' AND idempotency_key IS NOT NULL;
INSERT INTO @DUP@.command_proposals (id, command_type_name, payload, metadata_version, metadata_client_id,
    metadata_created_at, status, idempotency_key, created_at)
  VALUES ('first', 'Deposit', '{}', 1, 'caller', now(), 'approving', 'shared', now()),
         ('second', 'Deposit', '{}', 1, 'caller', now(), 'pending', 'shared', now());
DROP INDEX @FOREIGN@.command_proposals_open_idempotency;
CREATE UNIQUE INDEX command_proposals_open_idempotency ON @FOREIGN@.command_proposals
  (command_type_name, metadata_client_id, idempotency_key) WHERE status = 'pending' AND idempotency_key IS NOT NULL;
DROP INDEX @WALLET@.deadlines_claimable;
CREATE INDEX deadlines_claimable ON @WALLET@.deadlines (fire_at);
DROP INDEX @WALLET@.encryption_keys_by_subject;
CREATE INDEX encryption_keys_by_subject ON @WALLET@.encryption_keys (subject_key, subject_value);
UPDATE pg_index SET indisvalid = false WHERE indexrelid = '@WALLET@.encryption_keys_by_subject'::regclass;
ALTER TABLE @WALLET@.events ADD COLUMN manual_note text;
CREATE INDEX manual_index ON @WALLET@.events (metadata_client_id);
ALTER TABLE @WALLET@.events ALTER COLUMN payload SET STORAGE MAIN;
INSERT INTO roles (id, external_subject, name, superadmin, status, created_at)
  VALUES ('r1', 's1', 'One', false, 'active', now()), ('r2', 's2', 'Two', false, 'active', now());
INSERT INTO role_access_mappings (role_id, bounded_context, level, can_read_sensitive, status, created_at)
  VALUES ('r1', 'wallet', 'read', false, 'active', now()), ('r2', 'wallet', 'write', false, 'active', now());
