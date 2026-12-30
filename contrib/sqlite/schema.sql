-- Usage record of real keys for reseal's SQLite usage allocator.
--
-- One row per real key. Insert the row, with the limit the ledger declares,
-- before the key is enabled for writing. enabled = 0 stops new allocations
-- only. The file that holds this table holds nothing of the application.
--
-- allocated only grows: a record that goes back hands out slots a second
-- time, and the same real key is then used beyond its limit. The triggers
-- refuse to lower allocated, to change the key ID or the limit of a row, to
-- delete a row, and to insert a row for a key that has one. A limit that
-- could be raised would allow more encryptions than the key was created
-- for. A statement with OR
-- REPLACE deletes the rows it conflicts with, and without
-- recursive_triggers no DELETE trigger sees that; the INSERT trigger
-- therefore refuses it before the row is written. The table has no rowid,
-- so that no statement can name one to conflict with the row of another
-- key.
--
-- The triggers guard against mistakes, not against a process that may
-- change the schema of the file.
--
-- The file holds one statement per section; the sections are divided by
-- lines that hold "-- statement" only.
CREATE TABLE encryption_key_usage (
    key_id TEXT NOT NULL PRIMARY KEY COLLATE BINARY,
    allocated INTEGER NOT NULL DEFAULT 0,
    max_encryptions INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    CHECK (typeof(key_id) = 'text' AND key_id <> ''),
    CHECK (typeof(allocated) = 'integer' AND typeof(max_encryptions) = 'integer' AND typeof(enabled) = 'integer'),
    CHECK (max_encryptions BETWEEN 1 AND 4294967296),
    CHECK (allocated BETWEEN 0 AND max_encryptions)
) STRICT, WITHOUT ROWID
-- statement
CREATE TRIGGER encryption_key_usage_guard_insert BEFORE INSERT ON encryption_key_usage
BEGIN
    SELECT RAISE(ABORT, 'reseal: the real key has a usage record; a record is inserted once')
    WHERE EXISTS (SELECT 1 FROM encryption_key_usage WHERE key_id = NEW.key_id);
END
-- statement
CREATE TRIGGER encryption_key_usage_guard_update BEFORE UPDATE ON encryption_key_usage
BEGIN
    SELECT RAISE(ABORT, 'reseal: the real key of a usage record cannot change')
    WHERE NEW.key_id IS NOT OLD.key_id;
    SELECT RAISE(ABORT, 'reseal: the limit of a usage record cannot change')
    WHERE NEW.max_encryptions IS NOT OLD.max_encryptions;
    SELECT RAISE(ABORT, 'reseal: the allocated slots of a usage record cannot go back')
    WHERE NEW.allocated IS NULL OR NEW.allocated < OLD.allocated;
END
-- statement
CREATE TRIGGER encryption_key_usage_guard_delete BEFORE DELETE ON encryption_key_usage
BEGIN
    SELECT RAISE(ABORT, 'reseal: a usage record cannot be deleted; clear enabled instead');
END
