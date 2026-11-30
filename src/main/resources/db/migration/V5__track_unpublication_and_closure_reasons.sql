ALTER TABLE environment_publications
    ADD COLUMN publication_version bigint NOT NULL DEFAULT 1 CHECK (publication_version > 0);

ALTER TABLE request_history
    ADD COLUMN closure_reason text CHECK (closure_reason IS NULL OR state = 'Closed');
