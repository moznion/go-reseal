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
--   * the real key and the scheme of a generation never change, and a
--     generation is never deleted. To retire a generation, clear its permissions.
--
-- To change a key set only if nobody else changed it, start the transaction
-- with
--
--     UPDATE encryption_key_sets SET revision = revision + 1
--     WHERE key_name = $1 AND revision = $2;
--
-- and go on only when it updated a row. To switch the current generation,
-- clear can_encrypt of the old row before setting it on the new one, in one
-- transaction.
--
-- The triggers guard against mistakes, not against the table's owner. Give
-- write access only to the administrator's role and SELECT to the writers.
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
    -- The real key. Use the key_id of encryption_key_usage.
    key_id text NOT NULL CHECK (key_id <> ''),
    can_encrypt boolean NOT NULL DEFAULT false,
    can_decrypt boolean NOT NULL DEFAULT true,
    -- From this instant on the generation is not used for encryption. Not
    -- infinity: a deadline is an instant.
    expires_at timestamptz CHECK (isfinite(expires_at)),
    -- The limit of the real key, equal to max_encryptions of its row in
    -- encryption_key_usage.
    max_encryptions bigint CHECK (max_encryptions BETWEEN 1 AND 4294967296),
    -- The scheme the generation seals with: 1 = AES-256-GCM, 2 =
    -- XAES-256-GCM. Rows of the same key_id name the same scheme, also in
    -- different key sets. A current generation of scheme 2 needs no limit;
    -- without one its encryptions take no usage slot.
    scheme smallint NOT NULL DEFAULT 1 CHECK (scheme IN (1, 2)),
    PRIMARY KEY (key_name, version),
    UNIQUE (key_name, key_id),
    CHECK (NOT can_encrypt OR (can_decrypt AND expires_at IS NOT NULL AND (max_encryptions IS NOT NULL OR scheme = 2)))
);

-- At most one generation of a key set is the current one.
CREATE UNIQUE INDEX encryption_key_versions_current
    ON encryption_key_versions (key_name) WHERE can_encrypt;

CREATE FUNCTION reseal_guard_key_set() RETURNS trigger LANGUAGE plpgsql AS $$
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

CREATE FUNCTION reseal_guard_key_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'reseal: a generation cannot be deleted; clear its permissions instead';
    END IF;
    IF NEW.key_name <> OLD.key_name OR NEW.version <> OLD.version OR NEW.key_id <> OLD.key_id OR NEW.scheme <> OLD.scheme THEN
        RAISE EXCEPTION 'reseal: the key set, the number, the real key and the scheme of a generation cannot change';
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
CREATE FUNCTION reseal_bump_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW IS NOT DISTINCT FROM OLD THEN
        RETURN NULL;
    END IF;
    EXECUTE format('UPDATE %I.encryption_key_sets SET revision = revision + 1 WHERE key_name = $1', TG_TABLE_SCHEMA)
        USING NEW.key_name;
    RETURN NULL;
END
$$;

CREATE TRIGGER encryption_key_versions_revision
    AFTER INSERT OR UPDATE ON encryption_key_versions
    FOR EACH ROW EXECUTE FUNCTION reseal_bump_revision();

-- encryption_key_sets is referenced by the foreign key above, so it can be
-- truncated only together with encryption_key_versions.
CREATE FUNCTION reseal_refuse_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'reseal: key set tables cannot be truncated';
END
$$;

CREATE TRIGGER encryption_key_versions_no_truncate
    BEFORE TRUNCATE ON encryption_key_versions
    FOR EACH STATEMENT EXECUTE FUNCTION reseal_refuse_truncate();
