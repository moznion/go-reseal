-- State of key sets for reseal's SQLite key set store.
--
-- encryption_key_sets has one row per key set, encryption_key_versions one
-- row per generation of a key set. The key administrator maintains both;
-- writers only read them. expires_at is in microseconds since 1970-01-01
-- 00:00:00 UTC.
--
-- The triggers keep the promises the writers rely on:
--
--   * the revision of a key set increases with every change of its rows and
--     never goes back;
--   * the real key and the scheme of a generation never change, and a
--     generation is never deleted. To retire a generation, clear its permissions.
--
-- They do not depend on the settings of the administrator's connection:
-- neither on foreign_keys nor on recursive_triggers. A statement with OR
-- REPLACE deletes the rows it conflicts with, and without
-- recursive_triggers no DELETE trigger sees that. The triggers therefore
-- refuse, before the row is written, every INSERT and UPDATE that would
-- conflict with another row: a key set that exists, another real key for a
-- generation, and a second current generation. The tables have no rowid,
-- so that no statement can name one to conflict with a row of another key
-- set.
--
-- To change a key set only if nobody else changed it, start the transaction
-- with
--
--     UPDATE encryption_key_sets SET revision = revision + 1
--     WHERE key_name = ? AND revision = ?;
--
-- and go on only when it changed a row. To switch the current generation,
-- clear can_encrypt of the old row before setting it on the new one, in one
-- transaction.
--
-- The triggers guard against mistakes, not against a process that may
-- change the schema of the file.
--
-- The file holds one statement per section; the sections are divided by
-- lines that hold "-- statement" only.
CREATE TABLE encryption_key_sets (
    key_name TEXT NOT NULL PRIMARY KEY COLLATE BINARY CHECK (key_name <> ''),
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    -- Shortens the lease of the writers below their own setting. NULL: no
    -- shorter lease.
    lease_seconds INTEGER CHECK (lease_seconds >= 1)
) STRICT, WITHOUT ROWID
-- statement
CREATE TABLE encryption_key_versions (
    key_name TEXT NOT NULL COLLATE BINARY REFERENCES encryption_key_sets (key_name),
    version INTEGER NOT NULL CHECK (version BETWEEN 1 AND 4294967295),
    -- The real key. Use the key_id of encryption_key_usage.
    key_id TEXT NOT NULL COLLATE BINARY CHECK (key_id <> ''),
    can_encrypt INTEGER NOT NULL DEFAULT 0 CHECK (can_encrypt IN (0, 1)),
    can_decrypt INTEGER NOT NULL DEFAULT 1 CHECK (can_decrypt IN (0, 1)),
    -- From this instant on the generation is not used for encryption.
    expires_at INTEGER,
    -- The limit of the real key, equal to max_encryptions of its row in
    -- encryption_key_usage.
    max_encryptions INTEGER CHECK (max_encryptions BETWEEN 1 AND 4294967296),
    -- The scheme the generation seals with: 1 = AES-256-GCM, 2 =
    -- XAES-256-GCM. Rows of the same key_id name the same scheme, also in
    -- different key sets. A current generation of scheme 2 needs no limit;
    -- without one its encryptions take no usage slot.
    scheme INTEGER NOT NULL DEFAULT 1 CHECK (scheme IN (1, 2)),
    PRIMARY KEY (key_name, version),
    UNIQUE (key_name, key_id),
    CHECK (can_encrypt = 0 OR (can_decrypt = 1 AND expires_at IS NOT NULL AND (max_encryptions IS NOT NULL OR scheme = 2)))
) STRICT, WITHOUT ROWID
-- statement
CREATE UNIQUE INDEX encryption_key_versions_current
    ON encryption_key_versions (key_name) WHERE can_encrypt = 1
-- statement
CREATE TRIGGER encryption_key_sets_guard_insert BEFORE INSERT ON encryption_key_sets
BEGIN
    SELECT RAISE(ABORT, 'reseal: the key set exists; a key set is inserted once')
    WHERE EXISTS (SELECT 1 FROM encryption_key_sets WHERE key_name = NEW.key_name);
END
-- statement
CREATE TRIGGER encryption_key_sets_guard_update BEFORE UPDATE ON encryption_key_sets
BEGIN
    SELECT RAISE(ABORT, 'reseal: a key set cannot be renamed') WHERE NEW.key_name <> OLD.key_name;
    SELECT RAISE(ABORT, 'reseal: the revision of a key set cannot go back') WHERE NEW.revision < OLD.revision;
END
-- statement
CREATE TRIGGER encryption_key_sets_lease AFTER UPDATE OF lease_seconds ON encryption_key_sets
WHEN NEW.revision = OLD.revision AND NEW.lease_seconds IS NOT OLD.lease_seconds
BEGIN
    UPDATE encryption_key_sets SET revision = revision + 1 WHERE key_name = NEW.key_name;
END
-- statement
CREATE TRIGGER encryption_key_sets_guard_delete BEFORE DELETE ON encryption_key_sets
BEGIN
    SELECT RAISE(ABORT, 'reseal: a key set cannot be deleted');
END
-- statement
CREATE TRIGGER encryption_key_versions_guard_insert BEFORE INSERT ON encryption_key_versions
BEGIN
    SELECT RAISE(ABORT, 'reseal: the key set of the generation does not exist')
    WHERE NOT EXISTS (SELECT 1 FROM encryption_key_sets WHERE key_name = NEW.key_name);
    SELECT RAISE(ABORT, 'reseal: the generation exists with another real key or another scheme, or the real key with another generation')
    WHERE EXISTS (SELECT 1 FROM encryption_key_versions
                  WHERE key_name = NEW.key_name
                    AND ((version = NEW.version AND (key_id <> NEW.key_id OR scheme <> NEW.scheme)) OR (key_id = NEW.key_id AND version <> NEW.version)));
    SELECT RAISE(ABORT, 'reseal: the key set has another current generation; clear its can_encrypt first')
    WHERE NEW.can_encrypt = 1
      AND EXISTS (SELECT 1 FROM encryption_key_versions
                  WHERE key_name = NEW.key_name AND can_encrypt = 1 AND version <> NEW.version);
END
-- statement
CREATE TRIGGER encryption_key_versions_guard_update BEFORE UPDATE ON encryption_key_versions
BEGIN
    SELECT RAISE(ABORT, 'reseal: the key set, the number, the real key and the scheme of a generation cannot change')
    WHERE NEW.key_name <> OLD.key_name OR NEW.version <> OLD.version OR NEW.key_id <> OLD.key_id OR NEW.scheme <> OLD.scheme;
    SELECT RAISE(ABORT, 'reseal: the key set has another current generation; clear its can_encrypt first')
    WHERE NEW.can_encrypt = 1
      AND EXISTS (SELECT 1 FROM encryption_key_versions
                  WHERE key_name = NEW.key_name AND can_encrypt = 1 AND version <> NEW.version);
END
-- statement
CREATE TRIGGER encryption_key_versions_guard_delete BEFORE DELETE ON encryption_key_versions
BEGIN
    SELECT RAISE(ABORT, 'reseal: a generation cannot be deleted; clear its permissions instead');
END
-- statement
CREATE TRIGGER encryption_key_versions_revision_insert AFTER INSERT ON encryption_key_versions
BEGIN
    UPDATE encryption_key_sets SET revision = revision + 1 WHERE key_name = NEW.key_name;
END
-- statement
CREATE TRIGGER encryption_key_versions_revision_update AFTER UPDATE ON encryption_key_versions
-- The revision follows the rows that were written: an update that changed
-- nothing leaves it as it is.
WHEN NEW.can_encrypt IS NOT OLD.can_encrypt OR NEW.can_decrypt IS NOT OLD.can_decrypt
  OR NEW.expires_at IS NOT OLD.expires_at OR NEW.max_encryptions IS NOT OLD.max_encryptions
BEGIN
    UPDATE encryption_key_sets SET revision = revision + 1 WHERE key_name = NEW.key_name;
END
