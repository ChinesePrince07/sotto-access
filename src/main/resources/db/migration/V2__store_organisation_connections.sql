CREATE TABLE organisation_connections (
    issuer text NOT NULL,
    org_id text NOT NULL,
    connection_id uuid,
    active_attempt uuid,
    key_id text,
    credential bytea,
    PRIMARY KEY (issuer, org_id),
    CHECK (num_nonnulls(connection_id, active_attempt, key_id, credential) IN (0, 4))
);

CREATE TABLE connection_attempts (
    issuer text NOT NULL,
    org_id text NOT NULL,
    attempt_id uuid NOT NULL,
    key_id text NOT NULL,
    credential bytea NOT NULL,
    verified boolean NOT NULL DEFAULT false,
    retry_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, attempt_id),
    FOREIGN KEY (issuer, org_id) REFERENCES organisation_connections (issuer, org_id)
);

CREATE INDEX connection_attempts_due ON connection_attempts (issuer, retry_at);
