-- Wrapped real keys for reseal's SQLite wrapped key store.
--
-- One row per real key: the form of the key that a key management service
-- encrypted. The row is the only copy of the real key. Keep it, and its
-- backups, for as long as a value encrypted with the key must be readable.
--
-- A process that resolves real keys only reads the table: give it SELECT
-- and nothing else. The administrator inserts a row per real key and
-- updates wrapped_key when the key is wrapped again.
--
-- The triggers keep a row from being deleted and from being moved to
-- another real key ID; the wrapped key itself can be replaced by the same
-- real key wrapped again. They guard against mistakes, not against the
-- table's owner.
--
-- INSERT OR REPLACE would delete a row without firing a delete trigger, so
-- a second row for a real key ID is refused before the insert.
--
-- The file holds one statement per section; the sections are divided by
-- lines that hold "-- statement" only.
CREATE TABLE encryption_wrapped_keys (
    -- The real key. Use the key_id of encryption_key_versions.
    key_id TEXT NOT NULL COLLATE BINARY PRIMARY KEY CHECK (key_id <> ''),
    wrapped_key BLOB NOT NULL CHECK (length(wrapped_key) > 0)
) STRICT, WITHOUT ROWID
-- statement
CREATE TRIGGER encryption_wrapped_keys_guard_insert BEFORE INSERT ON encryption_wrapped_keys
BEGIN
    SELECT RAISE(ABORT, 'reseal: the real key ID has a wrapped key; a wrapped key is inserted once')
    WHERE EXISTS (SELECT 1 FROM encryption_wrapped_keys WHERE key_id = NEW.key_id);
END
-- statement
CREATE TRIGGER encryption_wrapped_keys_guard_update BEFORE UPDATE ON encryption_wrapped_keys
BEGIN
    SELECT RAISE(ABORT, 'reseal: the real key ID of a wrapped key cannot change') WHERE NEW.key_id <> OLD.key_id;
END
-- statement
CREATE TRIGGER encryption_wrapped_keys_guard_delete BEFORE DELETE ON encryption_wrapped_keys
BEGIN
    SELECT RAISE(ABORT, 'reseal: a wrapped key cannot be deleted');
END
