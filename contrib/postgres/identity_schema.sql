-- Identities of real keys for reseal's PostgreSQL identity store.
--
-- One row per real key ID that has sealed, with the fingerprint of its key:
-- HMAC-SHA-256 with the real key as the HMAC key over a fixed label. The
-- two unique columns make a real key ID stand for one key, and a key for
-- one real key ID. The writers insert the rows themselves.
--
-- A row is never changed or deleted: an identity that could be replaced
-- would let another key take the place of a real key, with a count of
-- encryptions of its own. The triggers refuse UPDATE, DELETE and TRUNCATE.
-- They guard against mistakes, not against the table's owner.
--
-- Whoever reads the table learns which real key IDs share a key, and can
-- test a guess of a key against its fingerprint. Give access to the roles
-- of the components that hold the keys, and to no other.
CREATE TABLE encryption_key_identities (
    key_id text PRIMARY KEY CHECK (key_id <> ''),
    fingerprint bytea NOT NULL UNIQUE CHECK (octet_length(fingerprint) = 32)
);

CREATE FUNCTION reseal_refuse_key_identity_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'reseal: the identity of a real key cannot be changed or deleted';
END
$$;

CREATE TRIGGER encryption_key_identities_guard
    BEFORE UPDATE OR DELETE ON encryption_key_identities
    FOR EACH ROW EXECUTE FUNCTION reseal_refuse_key_identity_change();

CREATE TRIGGER encryption_key_identities_no_truncate
    BEFORE TRUNCATE ON encryption_key_identities
    FOR EACH STATEMENT EXECUTE FUNCTION reseal_refuse_key_identity_change();
