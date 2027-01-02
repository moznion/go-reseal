-- Wrapped real keys for reseal's PostgreSQL wrapped key store.
--
-- The form of a real key that a key management service encrypted. A real
-- key has one row for the wrapped key it was created with (wrapping 1) and
-- one more for every time it was wrapped again; the row with the highest
-- wrapping is the one in use. These rows are the only copy of the real key.
-- Keep them, and their backups, for as long as a value encrypted with the
-- key must be readable.
--
-- Rows are only added. The triggers refuse every UPDATE and DELETE, and an
-- INSERT whose wrapping is not the next one of its real key, so no
-- statement overwrites or removes a wrapped key. When a new wrapped key
-- turns out to be wrong, insert the earlier one again as the next
-- wrapping. The triggers guard against mistakes, not against the table's
-- owner.
--
-- A process that resolves real keys only reads the table: give it SELECT
-- and nothing else. The administrator needs SELECT and INSERT.
--
-- The trigger functions run with the privileges of whoever writes. Each has
-- a search_path of its own, so that a function or an operator that somebody
-- else created in a schema of the writer's search_path is not run.
CREATE TABLE encryption_wrapped_keys (
    -- The real key. Use the key_id of encryption_key_versions.
    key_id text NOT NULL CHECK (key_id <> ''),
    wrapping bigint NOT NULL CHECK (wrapping >= 1),
    wrapped_key bytea NOT NULL CHECK (octet_length(wrapped_key) BETWEEN 1 AND 65536),
    PRIMARY KEY (key_id, wrapping)
);

-- The table is found through the trigger's own table, not through the
-- search path of whoever writes.
CREATE FUNCTION reseal_guard_wrapped_key() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    newest bigint;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'reseal: a wrapped key cannot be changed or deleted; insert the next wrapping instead';
    END IF;
    EXECUTE pg_catalog.format('SELECT max(wrapping) FROM %I.%I WHERE key_id = $1', TG_TABLE_SCHEMA, TG_TABLE_NAME)
        INTO newest USING NEW.key_id;
    IF NEW.wrapping <> coalesce(newest, 0) + 1 THEN
        RAISE EXCEPTION 'reseal: the wrapping of a wrapped key must be the next one of its real key';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER encryption_wrapped_keys_guard
    BEFORE INSERT OR UPDATE OR DELETE ON encryption_wrapped_keys
    FOR EACH ROW EXECUTE FUNCTION reseal_guard_wrapped_key();

CREATE FUNCTION reseal_refuse_wrapped_key_truncate() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'reseal: the wrapped keys cannot be truncated';
END
$$;

CREATE TRIGGER encryption_wrapped_keys_no_truncate
    BEFORE TRUNCATE ON encryption_wrapped_keys
    FOR EACH STATEMENT EXECUTE FUNCTION reseal_refuse_wrapped_key_truncate();
