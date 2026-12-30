-- Identities of real keys for reseal's MySQL identity store.
--
-- One row per real key ID that has sealed, with the fingerprint of its key:
-- HMAC-SHA-256 with the real key as the HMAC key over a fixed label. The
-- primary key and the unique key make a real key ID stand for one key, and
-- a key for one real key ID. The writers insert the rows themselves.
--
-- A row is never changed or deleted: an identity that could be replaced
-- would let another key take the place of a real key, with a count of
-- encryptions of its own. The triggers refuse UPDATE and DELETE; REPLACE
-- deletes the row it conflicts with and is refused with it. TRUNCATE fires
-- no trigger: give no account the DROP privilege on the table.
--
-- Whoever reads the table learns which real key IDs share a key, and can
-- test a guess of a key against its fingerprint. Give access to the
-- accounts of the components that hold the keys, and to no other.
--
-- The file holds one statement per section; the sections are divided by
-- lines that hold "-- statement" only.
CREATE TABLE encryption_key_identities (
    key_id VARBINARY(255) NOT NULL PRIMARY KEY,
    fingerprint VARBINARY(32) NOT NULL,
    UNIQUE KEY encryption_key_identities_fingerprint (fingerprint),
    CONSTRAINT encryption_key_identities_key_id CHECK (key_id <> ''),
    CONSTRAINT encryption_key_identities_length CHECK (LENGTH(fingerprint) = 32)
) ENGINE=InnoDB
-- statement
CREATE TRIGGER encryption_key_identities_guard_update BEFORE UPDATE ON encryption_key_identities FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: the identity of a real key cannot be changed'
-- statement
CREATE TRIGGER encryption_key_identities_guard_delete BEFORE DELETE ON encryption_key_identities FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: the identity of a real key cannot be deleted'
