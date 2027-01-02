-- State of key sets for reseal's PostgreSQL key set store.
--
-- encryption_key_sets has one row per key set, encryption_key_versions one
-- row per generation of a key set. The key administrator maintains both;
-- writers only read them.
--
-- The triggers below keep the promises the writers rely on:
--
--   * the revision of a key set increases with every change of its rows and
--     never goes back;
--   * the real key of a generation never changes, and a
--     generation is never deleted. To retire a generation, set its status
--     to 'disabled'.
--
-- To change a key set only if nobody else changed it, start the transaction
-- with
--
--     UPDATE reseal.encryption_key_sets SET revision = revision + 1
--     WHERE key_name = $1 AND revision = $2;
--
-- where reseal is the schema of the tables, and go on only when it updated a
-- row. Run such statements with the search_path pg_catalog, pg_temp, so that
-- no object that somebody else created takes part in them. To switch the current generation,
-- set the status of the old row to 'decrypt_only' before setting that of the
-- new one to 'current', in one transaction.
--
-- The triggers guard against mistakes, not against the table's owner. Give
-- write access only to the administrator's role and SELECT to the writers.
--
-- The trigger functions run with the privileges of whoever writes. Each has
-- a search_path of its own, so that a function or an operator that somebody
-- else created in a schema of the writer's search_path is not run.
CREATE TABLE encryption_key_sets (
    key_name text PRIMARY KEY CHECK (octet_length(key_name) BETWEEN 1 AND 65535),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
    -- Shortens the lease of the writers below their own setting. NULL: no
    -- shorter lease.
    lease_seconds integer CHECK (lease_seconds >= 1)
);

CREATE TABLE encryption_key_versions (
    key_name text NOT NULL REFERENCES encryption_key_sets (key_name),
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 4294967295),
    -- The ID of the real key, as the writers' KeyProvider knows it.
    key_id text NOT NULL CHECK (key_id <> ''),
    -- current: encrypts until expires_at, and decrypts. decrypt_only: only
    -- decrypts. disabled: neither. Every change between them is allowed.
    -- There is no default: an INSERT names the status.
    status text NOT NULL CHECK (status IN ('current', 'decrypt_only', 'disabled')),
    -- From this instant on the generation is not used for encryption. Not
    -- infinity: a deadline is an instant.
    expires_at timestamptz CHECK (isfinite(expires_at)),
    PRIMARY KEY (key_name, version),
    UNIQUE (key_name, key_id),
    CHECK (status <> 'current' OR expires_at IS NOT NULL)
);

-- At most one generation of a key set is the current one.
CREATE UNIQUE INDEX encryption_key_versions_current
    ON encryption_key_versions (key_name) WHERE status = 'current';

CREATE FUNCTION reseal_guard_key_set() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'reseal: a key set cannot be deleted';
    END IF;
    IF NEW.key_name <> OLD.key_name THEN
        RAISE EXCEPTION 'reseal: a key set cannot be renamed';
    END IF;
    IF NEW.revision < OLD.revision THEN
        RAISE EXCEPTION 'reseal: the revision of a key set cannot go back';
    END IF;
    IF NEW.revision = OLD.revision AND NEW.lease_seconds IS DISTINCT FROM OLD.lease_seconds THEN
        NEW.revision := OLD.revision + 1;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER encryption_key_sets_guard
    BEFORE UPDATE OR DELETE ON encryption_key_sets
    FOR EACH ROW EXECUTE FUNCTION reseal_guard_key_set();

CREATE FUNCTION reseal_guard_key_version() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'reseal: a generation cannot be deleted; set its status to disabled instead';
    END IF;
    IF NEW.key_name <> OLD.key_name OR NEW.version <> OLD.version OR NEW.key_id <> OLD.key_id THEN
        RAISE EXCEPTION 'reseal: the key set, the number and the real key of a generation cannot change';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER encryption_key_versions_guard
    BEFORE UPDATE OR DELETE ON encryption_key_versions
    FOR EACH ROW EXECUTE FUNCTION reseal_guard_key_version();

-- The revision follows the rows that were written, so it runs after the
-- row: an INSERT that ON CONFLICT skipped and an UPDATE that changed nothing
-- leave it as it is. The key set is found in the schema of the table that
-- was written, not through the search path of whoever wrote.
CREATE FUNCTION reseal_bump_revision() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW IS NOT DISTINCT FROM OLD THEN
        RETURN NULL;
    END IF;
    EXECUTE pg_catalog.format('UPDATE %I.encryption_key_sets SET revision = revision + 1 WHERE key_name = $1', TG_TABLE_SCHEMA)
        USING NEW.key_name;
    RETURN NULL;
END
$$;

CREATE TRIGGER encryption_key_versions_revision
    AFTER INSERT OR UPDATE ON encryption_key_versions
    FOR EACH ROW EXECUTE FUNCTION reseal_bump_revision();

-- encryption_key_sets is referenced by the foreign key above, so it can be
-- truncated only together with encryption_key_versions.
CREATE FUNCTION reseal_refuse_truncate() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'reseal: key set tables cannot be truncated';
END
$$;

CREATE TRIGGER encryption_key_versions_no_truncate
    BEFORE TRUNCATE ON encryption_key_versions
    FOR EACH STATEMENT EXECUTE FUNCTION reseal_refuse_truncate();
