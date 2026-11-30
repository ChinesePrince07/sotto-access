ALTER TABLE access_requests
    ADD COLUMN next_check_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP;

CREATE INDEX open_requests_due ON access_requests (issuer, next_check_at, id)
    WHERE state IN ('Pending', 'Approved');

-- An observation from Sotto has no human actor. Existing decisions retain their actor.
ALTER TABLE request_history
    ALTER COLUMN actor_id DROP NOT NULL,
    ADD CHECK (actor_id IS NOT NULL OR state IN ('Fulfilled', 'Access already granted', 'Closed'));
