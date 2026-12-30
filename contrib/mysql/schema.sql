-- Usage record of real keys for reseal's MySQL usage allocator.
--
-- One row per real key. Insert the row, with the limit the ledger declares,
-- before the key is enabled for writing. key_id is binary so that no
-- collation treats two IDs as one. enabled = 0 stops new allocations only.
--
-- allocated only grows: a record that goes back hands out slots a second
-- time, and the same real key is then used beyond its limit. The triggers
-- refuse to lower allocated, to change the key ID or the limit of a row and
-- to delete a row; REPLACE deletes the row it conflicts with and is refused
-- with it. A limit that could be raised would allow more encryptions than
-- the key was created for.
--
-- The triggers guard against mistakes, not against the table's owner.
-- TRUNCATE fires no trigger: give no account the DROP privilege on the
-- table.
--
-- The file holds one statement per section; the sections are divided by
-- lines that hold "-- statement" only.
CREATE TABLE encryption_key_usage (
    key_id VARBINARY(255) NOT NULL PRIMARY KEY,
    allocated BIGINT NOT NULL DEFAULT 0,
    max_encryptions BIGINT NOT NULL,
    enabled TINYINT NOT NULL DEFAULT 1,
    CONSTRAINT encryption_key_usage_key_id CHECK (key_id <> ''),
    CONSTRAINT encryption_key_usage_enabled CHECK (enabled IN (0, 1)),
    CONSTRAINT encryption_key_usage_limit CHECK (max_encryptions BETWEEN 1 AND 4294967296),
    CONSTRAINT encryption_key_usage_allocated CHECK (allocated BETWEEN 0 AND max_encryptions)
) ENGINE=InnoDB
-- statement
CREATE TRIGGER encryption_key_usage_guard_update BEFORE UPDATE ON encryption_key_usage FOR EACH ROW
BEGIN
    IF NOT (NEW.key_id <=> OLD.key_id) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: the real key of a usage record cannot change';
    END IF;
    IF NOT (NEW.max_encryptions <=> OLD.max_encryptions) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: the limit of a usage record cannot change';
    END IF;
    IF NEW.allocated IS NULL OR NEW.allocated < OLD.allocated THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: the allocated slots of a usage record cannot go back';
    END IF;
END
-- statement
CREATE TRIGGER encryption_key_usage_guard_delete BEFORE DELETE ON encryption_key_usage FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reseal: a usage record cannot be deleted; clear enabled instead'
