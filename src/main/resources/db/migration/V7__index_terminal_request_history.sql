CREATE INDEX terminal_request_history_by_time ON request_history (recorded_at, request_id)
    WHERE state NOT IN ('Pending', 'Approved');
