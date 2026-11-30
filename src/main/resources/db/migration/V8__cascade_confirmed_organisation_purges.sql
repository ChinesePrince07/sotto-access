ALTER TABLE organisation_connections
    ADD COLUMN purge_confirmed boolean NOT NULL DEFAULT false,
    ADD COLUMN next_lifecycle_check timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ADD CHECK (NOT purge_confirmed OR active_attempt IS NULL);
CREATE INDEX organisation_lifecycle_due ON organisation_connections (issuer, next_lifecycle_check, org_id);

ALTER TABLE connection_attempts
    DROP CONSTRAINT connection_attempts_issuer_org_id_fkey,
    ADD FOREIGN KEY (issuer, org_id) REFERENCES organisation_connections ON DELETE CASCADE;
CREATE INDEX connection_attempts_by_org ON connection_attempts (issuer, org_id);

ALTER TABLE environment_publications
    DROP CONSTRAINT environment_publications_issuer_org_id_fkey,
    ADD FOREIGN KEY (issuer, org_id) REFERENCES organisation_connections ON DELETE CASCADE;

ALTER TABLE access_requests
    DROP CONSTRAINT access_requests_issuer_org_id_env_id_fkey,
    ADD FOREIGN KEY (issuer, org_id, env_id) REFERENCES environment_publications ON DELETE CASCADE;
CREATE INDEX requests_by_publication ON access_requests (issuer, org_id, env_id);
