-- Wrapped real keys for reseal's PostgreSQL wrapped key store.
--
-- One row per real key: the form of the key that a key management service
-- encrypted. The row is the only copy of the real key. Keep it, and its
-- backups, for as long as a value encrypted with the key must be readable.
--
-- A process that resolves real keys only reads the table: give it SELECT
-- and nothing else. The administrator inserts a row per real key and
-- updates wrapped_key when the key is wrapped again.
--
-- The triggers keep a row from being deleted and from being moved to
-- another real key ID; the wrapped key itself can be replaced by the same
-- real key wrapped again. They guard against mistakes, not against the
-- table's owner.
CREATE TABLE encryption_wrapped_keys (
    -- The real key. Use the key_id of encryption_key_versions.
    key_id text PRIMARY KEY CHECK (key_id <> ''),
    wrapped_key bytea NOT NULL CHECK (octet_length(wrapped_key) > 0)
);

CREATE FUNCTION reseal_guard_wrapped_key() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'reseal: a wrapped key cannot be deleted';
    END IF;
    IF NEW.key_id <> OLD.key_id THEN
        RAISE EXCEPTION 'reseal: the real key ID of a wrapped key cannot change';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER encryption_wrapped_keys_guard
    BEFORE UPDATE OR DELETE ON encryption_wrapped_keys
    FOR EACH ROW EXECUTE FUNCTION reseal_guard_wrapped_key();

CREATE FUNCTION reseal_refuse_wrapped_key_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'reseal: the wrapped keys cannot be truncated';
END
$$;

CREATE TRIGGER encryption_wrapped_keys_no_truncate
    BEFORE TRUNCATE ON encryption_wrapped_keys
    FOR EACH STATEMENT EXECUTE FUNCTION reseal_refuse_wrapped_key_truncate();
