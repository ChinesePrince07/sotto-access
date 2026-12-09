ALTER TABLE request_history
    ADD COLUMN decline_note varchar(500) CHECK (decline_note IS NULL OR state = 'Declined');
