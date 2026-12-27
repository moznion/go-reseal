-- Usage record of real keys for reseal's PostgreSQL allocator.
--
-- The key administrator creates one row per real key before the key is
-- enabled for writing, with max_encryptions between 1 and 4294967296 (2^32),
-- equal to the limit the writers' ledgers declare for the key.
--
-- The allocator updates this table directly. The constraints below keep a
-- record inside its limit, but they cannot stop a role with write access
-- from lowering allocated or recreating a row. Give write access only to the
-- role of the trusted component that runs the allocator, and none to other
-- application roles.
CREATE TABLE encryption_key_usage (
    key_id text PRIMARY KEY,
    allocated bigint NOT NULL DEFAULT 0,
    max_encryptions bigint NOT NULL CHECK (max_encryptions BETWEEN 1 AND 4294967296),
    enabled boolean NOT NULL DEFAULT true,
    CHECK (allocated BETWEEN 0 AND max_encryptions)
);
