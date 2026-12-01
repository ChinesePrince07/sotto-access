-- Run on the dedicated Access database. All output is deployment wide.
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;

SELECT count(*) FILTER (WHERE restore_check_at IS NOT NULL) AS guarded_organisations,
       count(*) FILTER (WHERE restore_check_at <= now()) AS due_restore_checks,
       count(*) FILTER (WHERE purge_confirmed) AS confirmed_purges_remaining,
       count(*) FILTER (WHERE restore_check_at IS NULL AND next_lifecycle_check <= now()) AS due_lifecycle_checks
FROM access.organisation_connections;

SELECT count(*) AS overdue_grant_checks,
       coalesce(max(extract(epoch FROM now() - r.next_check_at))::bigint, 0) AS oldest_overdue_check_seconds
FROM access.access_requests r
JOIN access.available_organisation_connections c USING (issuer, org_id)
WHERE r.state IN ('Pending', 'Approved') AND c.active_attempt IS NOT NULL AND r.next_check_at <= now();

SELECT count(*) AS grant_observations_in_24_hours,
       max(extract(epoch FROM h.recorded_at - preceding.recorded_at))::bigint AS longest_confirmation_wait_seconds
FROM access.request_history h
JOIN LATERAL (
    SELECT p.recorded_at FROM access.request_history p
    WHERE p.request_id = h.request_id AND p.id < h.id
        AND p.state = CASE WHEN h.state = 'Fulfilled' THEN 'Approved' ELSE 'Pending' END
    ORDER BY p.id DESC LIMIT 1
) preceding ON true
WHERE h.state IN ('Fulfilled', 'Access already granted') AND h.recorded_at > now() - interval '24 hours';

COMMIT;
