-- The kind of data subject a role's identity is (a sensitive field's
-- subject key). A role without `can_read_sensitive` reads a sensitive field
-- only when its external subject is the field's subject value and the
-- field's subject key is this one; NULL keeps the value-only match roles
-- had before (audit 2026-11-30).
ALTER TABLE roles ADD COLUMN identity_subject_key TEXT;
