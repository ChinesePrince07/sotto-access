-- An offline restore can arm an archive from before this migration.
ALTER TABLE organisation_connections ADD COLUMN IF NOT EXISTS restore_check_at timestamptz;
CREATE INDEX organisation_restore_due ON organisation_connections (issuer, restore_check_at, org_id)
    WHERE restore_check_at IS NOT NULL;

CREATE VIEW available_organisation_connections AS
    SELECT issuer, org_id, active_attempt, connection_id, key_id, credential, purge_confirmed, next_lifecycle_check
    FROM organisation_connections WHERE restore_check_at IS NULL;
