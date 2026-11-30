CREATE TABLE environment_publications (
    issuer text NOT NULL,
    org_id text NOT NULL,
    env_id text NOT NULL CHECK (env_id ~ '^[A-Za-z0-9_-]{1,128}$'),
    label varchar(120) NOT NULL CHECK (length(trim(label)) > 0),
    published boolean NOT NULL DEFAULT true,
    PRIMARY KEY (issuer, org_id, env_id),
    FOREIGN KEY (issuer, org_id) REFERENCES organisation_connections (issuer, org_id)
);
