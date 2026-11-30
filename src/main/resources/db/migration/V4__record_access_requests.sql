CREATE DOMAIN access_request_state AS text CHECK (VALUE IN
    ('Pending', 'Approved', 'Declined', 'Withdrawn', 'Fulfilled', 'Access already granted', 'Closed'));

CREATE TABLE access_requests (
    id uuid PRIMARY KEY,
    issuer text NOT NULL,
    org_id text NOT NULL,
    env_id text NOT NULL,
    requester_id text NOT NULL,
    label varchar(120) NOT NULL,
    reason varchar(500),
    state access_request_state NOT NULL,
    FOREIGN KEY (issuer, org_id, env_id) REFERENCES environment_publications (issuer, org_id, env_id)
);

CREATE UNIQUE INDEX one_open_environment_request
    ON access_requests (issuer, org_id, env_id, requester_id)
    WHERE state IN ('Pending', 'Approved');

CREATE TABLE request_history (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id uuid NOT NULL REFERENCES access_requests (id) ON DELETE CASCADE,
    state access_request_state NOT NULL,
    actor_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT current_timestamp
);
CREATE INDEX request_history_order ON request_history (request_id, id);

-- Retention may delete a whole request. Individual transitions stay immutable.
CREATE FUNCTION protect_request_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND NOT EXISTS (SELECT FROM access_requests WHERE id = OLD.request_id) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'request history is append only';
END;
$$;

CREATE TRIGGER protect_request_history BEFORE UPDATE OR DELETE ON request_history
    FOR EACH ROW EXECUTE FUNCTION protect_request_history();
