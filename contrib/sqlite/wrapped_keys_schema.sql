-- Wrapped real keys for reseal's SQLite wrapped key store.
--
-- The form of a real key that a key management service encrypted. A real
-- key has one row for the wrapped key it was created with (wrapping 1) and
-- one more for every time it was wrapped again; the row with the highest
-- wrapping is the one in use. These rows are the only copy of the real key.
-- Keep them, and their backups, for as long as a value encrypted with the
-- key must be readable.
--
-- Rows are only added. The triggers refuse every UPDATE and DELETE, and an
-- INSERT whose wrapping is not the next one of its real key, so no
-- statement overwrites or removes a wrapped key. When a new wrapped key
-- turns out to be wrong, insert the earlier one again as the next
-- wrapping. The triggers guard against mistakes, not against the table's
-- owner.
--
-- A process that resolves real keys only reads the table: give it SELECT
-- and nothing else. The administrator needs INSERT.
--
-- INSERT OR REPLACE would delete a row without firing a delete trigger; the
-- insert trigger refuses it, because the wrapping of the row it would
-- replace is not the next one.
--
-- The file holds one statement per section; the sections are divided by
-- lines that hold "-- statement" only.
CREATE TABLE encryption_wrapped_keys (
    -- The real key. Use the key_id of encryption_key_versions.
    key_id TEXT NOT NULL COLLATE BINARY CHECK (key_id <> ''),
    wrapping INTEGER NOT NULL CHECK (wrapping >= 1),
    wrapped_key BLOB NOT NULL CHECK (length(wrapped_key) > 0),
    PRIMARY KEY (key_id, wrapping)
) STRICT, WITHOUT ROWID
-- statement
CREATE TRIGGER encryption_wrapped_keys_guard_insert BEFORE INSERT ON encryption_wrapped_keys
BEGIN
    SELECT RAISE(ABORT, 'reseal: the wrapping of a wrapped key must be the next one of its real key')
    WHERE NEW.wrapping IS NOT (SELECT COALESCE(MAX(wrapping), 0) + 1 FROM encryption_wrapped_keys WHERE key_id = NEW.key_id);
END
-- statement
CREATE TRIGGER encryption_wrapped_keys_guard_update BEFORE UPDATE ON encryption_wrapped_keys
BEGIN
    SELECT RAISE(ABORT, 'reseal: a wrapped key cannot be changed; insert the next wrapping instead');
END
-- statement
CREATE TRIGGER encryption_wrapped_keys_guard_delete BEFORE DELETE ON encryption_wrapped_keys
BEGIN
    SELECT RAISE(ABORT, 'reseal: a wrapped key cannot be deleted');
END
