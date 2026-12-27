-- Usage record of real keys for reseal's MySQL usage allocator.
--
-- One row per real key. Insert the row, with the limit the ledger declares,
-- before the key is enabled for writing. key_id is binary so that no
-- collation treats two IDs as one. enabled = 0 stops new allocations only.
CREATE TABLE encryption_key_usage (
    key_id VARBINARY(255) NOT NULL PRIMARY KEY,
    allocated BIGINT NOT NULL DEFAULT 0,
    max_encryptions BIGINT NOT NULL,
    enabled TINYINT NOT NULL DEFAULT 1,
    CONSTRAINT encryption_key_usage_key_id CHECK (key_id <> ''),
    CONSTRAINT encryption_key_usage_enabled CHECK (enabled IN (0, 1)),
    CONSTRAINT encryption_key_usage_limit CHECK (max_encryptions BETWEEN 1 AND 4294967296),
    CONSTRAINT encryption_key_usage_allocated CHECK (allocated BETWEEN 0 AND max_encryptions)
) ENGINE=InnoDB
