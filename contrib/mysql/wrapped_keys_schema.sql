-- Wrapped real keys for reseal's MySQL wrapped key store.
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
-- TRUNCATE fires no trigger: give the account that writes the table no DROP
-- privilege on it.
--
-- The file holds one statement per section; the sections are divided by
-- lines that hold "-- statement" only.
CREATE TABLE encryption_wrapped_keys (
    -- The real key. Use the key_id of encryption_key_versions.
    key_id VARBINARY(255) NOT NULL,
    wrapped_key BLOB NOT NULL,
    PRIMARY KEY (key_id),
    CONSTRAINT encryption_wrapped_keys_key_id CHECK (key_id <> ''),
    CONSTRAINT encryption_wrapped_keys_wrapped CHECK (LENGTH(wrapped_key) > 0)
) ENGINE=InnoDB
-- statement
CREATE TRIGGER encryption_wrapped_keys_guard_update BEFORE UPDATE ON encryption_wrapped_keys FOR EACH ROW
BEGIN
    IF NEW.key_id <> OLD.key_id THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: the real key ID of a wrapped key cannot change';
    END IF;
END
-- statement
CREATE TRIGGER encryption_wrapped_keys_guard_delete BEFORE DELETE ON encryption_wrapped_keys FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: a wrapped key cannot be deleted'
