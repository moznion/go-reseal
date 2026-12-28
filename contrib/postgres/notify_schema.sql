-- Notifications for reseal's PostgreSQL notifier.
--
-- Run it once, after the DDL of the key set tables. From then on every
-- statement that inserts or updates rows of encryption_key_sets sends a
-- notification on the channel reseal_key_sets when its transaction commits;
-- that includes every change of encryption_key_versions, because it
-- increases the revision of its key set. A transaction that is rolled back
-- sends nothing.
--
-- The notification has no payload: it names no key set and no key. The
-- channel belongs to the database, so the key set tables of all schemas of
-- one database share it.
CREATE FUNCTION reseal_notify_key_sets() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('reseal_key_sets', '');
    RETURN NULL;
END
$$;

CREATE TRIGGER reseal_notify_key_sets
    AFTER INSERT OR UPDATE ON encryption_key_sets
    FOR EACH STATEMENT EXECUTE FUNCTION reseal_notify_key_sets();
