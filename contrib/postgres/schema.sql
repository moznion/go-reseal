-- Usage record of real keys for reseal's PostgreSQL allocator.
--
-- The key administrator creates one row per real key before the key is
-- enabled for writing, with max_encryptions between 1 and 4294967296 (2^32),
-- equal to the limit the writers' ledgers declare for the key.
--
-- allocated only grows: a record that goes back hands out slots a second
-- time, and the same real key is then used beyond its limit. The triggers
-- below refuse to lower allocated, to change the key ID or the limit of a
-- row, to delete a row and to truncate the table. A limit that could be
-- raised would allow more encryptions than the key was created for. To
-- stop the use of a key, clear enabled.
--
-- The triggers guard against mistakes, not against the table's owner. Give
-- write access only to the role of the trusted component that runs the
-- allocator, and none to other application roles.
CREATE TABLE encryption_key_usage (
    key_id text PRIMARY KEY,
    allocated bigint NOT NULL DEFAULT 0,
    max_encryptions bigint NOT NULL CHECK (max_encryptions BETWEEN 1 AND 4294967296),
    enabled boolean NOT NULL DEFAULT true,
    CHECK (allocated BETWEEN 0 AND max_encryptions)
);

CREATE FUNCTION reseal_guard_key_usage() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'reseal: a usage record cannot be deleted; clear enabled instead';
    END IF;
    IF NEW.key_id IS DISTINCT FROM OLD.key_id THEN
        RAISE EXCEPTION 'reseal: the real key of a usage record cannot change';
    END IF;
    IF NEW.max_encryptions IS DISTINCT FROM OLD.max_encryptions THEN
        RAISE EXCEPTION 'reseal: the limit of a usage record cannot change';
    END IF;
    IF NEW.allocated IS NULL OR NEW.allocated < OLD.allocated THEN
        RAISE EXCEPTION 'reseal: the allocated slots of a usage record cannot go back';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER encryption_key_usage_guard
    BEFORE UPDATE OR DELETE ON encryption_key_usage
    FOR EACH ROW EXECUTE FUNCTION reseal_guard_key_usage();

CREATE FUNCTION reseal_refuse_key_usage_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'reseal: the usage record cannot be truncated';
END
$$;

CREATE TRIGGER encryption_key_usage_no_truncate
    BEFORE TRUNCATE ON encryption_key_usage
    FOR EACH STATEMENT EXECUTE FUNCTION reseal_refuse_key_usage_truncate();
