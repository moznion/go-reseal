-- Usage record of real keys for reseal's PostgreSQL allocator.
--
-- The key administrator creates one row per real key before the key is
-- enabled for writing, with max_encryptions between 1 and 4294967296 (2^32).
-- Application roles must not be able to recreate a row, decrease allocated or
-- raise max_encryptions: grant them only the right to run the allocation
-- statement, for example through a SECURITY DEFINER function or a dedicated
-- service.
CREATE TABLE encryption_key_usage (
    key_id text PRIMARY KEY,
    allocated bigint NOT NULL DEFAULT 0,
    max_encryptions bigint NOT NULL CHECK (max_encryptions BETWEEN 1 AND 4294967296),
    enabled boolean NOT NULL DEFAULT true,
    CHECK (allocated BETWEEN 0 AND max_encryptions)
);
