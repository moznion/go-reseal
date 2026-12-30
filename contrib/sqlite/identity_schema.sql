-- Identities of real keys for reseal's SQLite identity store.
--
-- One row per real key ID that has sealed, with the fingerprint of its key:
-- HMAC-SHA-256 with the real key as the HMAC key over a fixed label. The
-- primary key and the unique column make a real key ID stand for one key,
-- and a key for one real key ID. The writers insert the rows themselves.
--
-- A row is never changed or deleted: an identity that could be replaced
-- would let another key take the place of a real key, with a count of
-- encryptions of its own. The triggers refuse UPDATE and DELETE. INSERT OR
-- REPLACE deletes the rows it conflicts with without a DELETE trigger, so a
-- trigger refuses every INSERT of a real key ID or a fingerprint that is
-- recorded.
--
-- Whoever reads the file learns which real key IDs share a key, and can
-- test a guess of a key against its fingerprint. Give access to the
-- processes that hold the keys, and to no other.
--
-- The file holds one statement per section; the sections are divided by
-- lines that hold "-- statement" only.
CREATE TABLE encryption_key_identities (
    key_id TEXT NOT NULL COLLATE BINARY PRIMARY KEY CHECK (key_id <> ''),
    fingerprint BLOB NOT NULL UNIQUE CHECK (typeof(fingerprint) = 'blob' AND length(fingerprint) = 32)
) STRICT, WITHOUT ROWID
-- statement
CREATE TRIGGER encryption_key_identities_guard_insert BEFORE INSERT ON encryption_key_identities
BEGIN
    SELECT RAISE(ABORT, 'reseal: the real key ID or the key has an identity already')
    WHERE EXISTS (SELECT 1 FROM encryption_key_identities WHERE key_id = NEW.key_id OR fingerprint = NEW.fingerprint);
END
-- statement
CREATE TRIGGER encryption_key_identities_guard_update BEFORE UPDATE ON encryption_key_identities
BEGIN
    SELECT RAISE(ABORT, 'reseal: the identity of a real key cannot be changed');
END
-- statement
CREATE TRIGGER encryption_key_identities_guard_delete BEFORE DELETE ON encryption_key_identities
BEGIN
    SELECT RAISE(ABORT, 'reseal: the identity of a real key cannot be deleted');
END
