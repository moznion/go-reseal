-- Usage record of real keys for reseal's SQLite usage allocator.
--
-- One row per real key. Insert the row, with the limit the ledger declares,
-- before the key is enabled for writing. enabled = 0 stops new allocations
-- only. The file that holds this table holds nothing of the application.
CREATE TABLE encryption_key_usage (
    key_id TEXT NOT NULL PRIMARY KEY COLLATE BINARY,
    allocated INTEGER NOT NULL DEFAULT 0,
    max_encryptions INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    CHECK (typeof(key_id) = 'text' AND key_id <> ''),
    CHECK (typeof(allocated) = 'integer' AND typeof(max_encryptions) = 'integer' AND typeof(enabled) = 'integer'),
    CHECK (max_encryptions BETWEEN 1 AND 4294967296),
    CHECK (allocated BETWEEN 0 AND max_encryptions)
) STRICT
