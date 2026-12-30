-- Wrapped real keys for reseal's MySQL wrapped key store.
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
-- TRUNCATE fires no trigger: give the account that writes the table no DROP
-- privilege on it. In a session whose sql_mode is not strict, MySQL cuts a
-- value that is too long for its column instead of refusing it: write with
-- a strict sql_mode, as the WrappedKeyStore requires of its values itself.
--
-- The file holds one statement per section; the sections are divided by
-- lines that hold "-- statement" only.
CREATE TABLE encryption_wrapped_keys (
    -- The real key. Use the key_id of encryption_key_versions.
    key_id VARBINARY(255) NOT NULL,
    wrapping BIGINT NOT NULL,
    wrapped_key BLOB NOT NULL,
    PRIMARY KEY (key_id, wrapping),
    CONSTRAINT encryption_wrapped_keys_key_id CHECK (key_id <> ''),
    CONSTRAINT encryption_wrapped_keys_wrapping CHECK (wrapping >= 1),
    CONSTRAINT encryption_wrapped_keys_wrapped CHECK (LENGTH(wrapped_key) > 0)
) ENGINE=InnoDB
-- statement
CREATE TRIGGER encryption_wrapped_keys_guard_insert BEFORE INSERT ON encryption_wrapped_keys FOR EACH ROW
BEGIN
    IF NOT NEW.wrapping <=> (SELECT COALESCE(MAX(wrapping), 0) + 1 FROM encryption_wrapped_keys WHERE key_id = NEW.key_id) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: the wrapping of a wrapped key must be the next one of its real key';
    END IF;
END
-- statement
CREATE TRIGGER encryption_wrapped_keys_guard_update BEFORE UPDATE ON encryption_wrapped_keys FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: a wrapped key cannot be changed; insert the next wrapping instead'
-- statement
CREATE TRIGGER encryption_wrapped_keys_guard_delete BEFORE DELETE ON encryption_wrapped_keys FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: a wrapped key cannot be deleted'
