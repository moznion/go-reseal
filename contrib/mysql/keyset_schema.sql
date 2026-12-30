-- State of key sets for reseal's MySQL key set store.
--
-- encryption_key_sets has one row per key set, encryption_key_versions one
-- row per generation of a key set. The key administrator maintains both;
-- writers only read them. Names and key IDs are binary, so that no
-- collation treats two of them as one. expires_at is in UTC.
--
-- The triggers keep the promises the writers rely on:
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
--     WHERE key_name = ? AND revision = ?;
--
-- and go on only when it changed a row. To switch the current generation,
-- clear can_encrypt of the old row before setting it on the new one, in one
-- transaction.
--
-- The triggers guard against mistakes, not against the tables' owner.
-- TRUNCATE fires no trigger: give the administrator's account no DROP
-- privilege on either table, and the writers SELECT only. The foreign key
-- protects encryption_key_sets from TRUNCATE only while foreign_key_checks
-- is on.
--
-- The file holds one statement per section; the sections are divided by
-- lines that hold "-- statement" only.
CREATE TABLE encryption_key_sets (
    key_name VARBINARY(255) NOT NULL PRIMARY KEY,
    revision BIGINT NOT NULL DEFAULT 1,
    -- Shortens the lease of the writers below their own setting. NULL: no
    -- shorter lease.
    lease_seconds INT NULL,
    CONSTRAINT encryption_key_sets_name CHECK (key_name <> ''),
    CONSTRAINT encryption_key_sets_revision CHECK (revision >= 1),
    CONSTRAINT encryption_key_sets_lease CHECK (lease_seconds >= 1)
) ENGINE=InnoDB
-- statement
CREATE TABLE encryption_key_versions (
    key_name VARBINARY(255) NOT NULL,
    version BIGINT NOT NULL,
    -- The real key. Use the key_id of encryption_key_usage.
    key_id VARBINARY(255) NOT NULL,
    can_encrypt TINYINT NOT NULL DEFAULT 0,
    can_decrypt TINYINT NOT NULL DEFAULT 1,
    -- From this instant on, in UTC, the generation is not used for
    -- encryption.
    expires_at DATETIME(6) NULL,
    -- The limit of the real key, equal to max_encryptions of its row in
    -- encryption_key_usage.
    max_encryptions BIGINT NULL,
    -- The scheme the generation seals with: 1 = AES-256-GCM, 2 =
    -- XAES-256-GCM. Rows of the same key_id name the same scheme, also in
    -- different key sets. A current generation of scheme 2 needs no limit;
    -- without one its encryptions take no usage slot.
    scheme TINYINT NOT NULL DEFAULT 1,
    -- The key set this generation is the current one of. Unique: at most one
    -- generation of a key set is the current one.
    current_of VARBINARY(255) AS (IF(can_encrypt = 1, key_name, NULL)) VIRTUAL,
    PRIMARY KEY (key_name, version),
    UNIQUE KEY encryption_key_versions_key (key_name, key_id),
    UNIQUE KEY encryption_key_versions_current (current_of),
    CONSTRAINT encryption_key_versions_set FOREIGN KEY (key_name) REFERENCES encryption_key_sets (key_name),
    CONSTRAINT encryption_key_versions_version CHECK (version BETWEEN 1 AND 4294967295),
    CONSTRAINT encryption_key_versions_key_id CHECK (key_id <> ''),
    CONSTRAINT encryption_key_versions_flags CHECK (can_encrypt IN (0, 1) AND can_decrypt IN (0, 1)),
    CONSTRAINT encryption_key_versions_limit CHECK (max_encryptions BETWEEN 1 AND 4294967296),
    CONSTRAINT encryption_key_versions_scheme CHECK (scheme IN (1, 2)),
    CONSTRAINT encryption_key_versions_writable CHECK (can_encrypt = 0 OR (can_decrypt = 1 AND expires_at IS NOT NULL AND (max_encryptions IS NOT NULL OR scheme = 2)))
) ENGINE=InnoDB
-- statement
CREATE TRIGGER encryption_key_sets_guard_update BEFORE UPDATE ON encryption_key_sets FOR EACH ROW
BEGIN
    IF NOT (NEW.key_name <=> OLD.key_name) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: a key set cannot be renamed';
    END IF;
    IF NEW.revision IS NULL OR NEW.revision < OLD.revision THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: the revision of a key set cannot go back';
    END IF;
    IF NEW.revision = OLD.revision AND NOT (NEW.lease_seconds <=> OLD.lease_seconds) THEN
        SET NEW.revision = OLD.revision + 1;
    END IF;
END
-- statement
CREATE TRIGGER encryption_key_sets_guard_delete BEFORE DELETE ON encryption_key_sets FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: a key set cannot be deleted'
-- statement
CREATE TRIGGER encryption_key_versions_guard_update BEFORE UPDATE ON encryption_key_versions FOR EACH ROW
BEGIN
    IF NOT (NEW.key_name <=> OLD.key_name AND NEW.version <=> OLD.version AND NEW.key_id <=> OLD.key_id AND NEW.scheme <=> OLD.scheme) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: the key set, the number, the real key and the scheme of a generation cannot change';
    END IF;
END
-- statement
CREATE TRIGGER encryption_key_versions_guard_delete BEFORE DELETE ON encryption_key_versions FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: a generation cannot be deleted; clear its permissions instead'
-- statement
CREATE TRIGGER encryption_key_versions_revision_insert AFTER INSERT ON encryption_key_versions FOR EACH ROW
    UPDATE encryption_key_sets SET revision = revision + 1 WHERE key_name = NEW.key_name
-- statement
CREATE TRIGGER encryption_key_versions_revision_update AFTER UPDATE ON encryption_key_versions FOR EACH ROW
BEGIN
    -- The revision follows the rows that were written: an update that
    -- changed nothing leaves it as it is.
    IF NOT (NEW.can_encrypt <=> OLD.can_encrypt AND NEW.can_decrypt <=> OLD.can_decrypt
            AND NEW.expires_at <=> OLD.expires_at AND NEW.max_encryptions <=> OLD.max_encryptions) THEN
        UPDATE encryption_key_sets SET revision = revision + 1 WHERE key_name = NEW.key_name;
    END IF;
END
