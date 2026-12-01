package uk.co.getsotto.access.requests;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnProperty(name = "access.sotto.issuer")
public class RequestRetention {
    private static final Duration CLOUD_RETENTION = Duration.ofDays(90);
    private static final String EXPIRED = """
            SELECT r.id FROM request_history h JOIN access_requests r ON r.id = h.request_id
            WHERE r.issuer = ? AND h.state = r.state AND h.state NOT IN ('Pending', 'Approved')
                AND h.recorded_at <= ?
            """;
    private final JdbcTemplate db;
    private final Clock clock;
    private final String issuer;
    private final Duration retention;

    RequestRetention(JdbcTemplate db, Clock clock, @Value("${access.sotto.issuer}") String issuer,
            @Value("${access.history.retention:90d}") Duration retention,
            @Value("${access.cloud.policy.enabled:false}") boolean cloud) {
        if (cloud && !CLOUD_RETENTION.equals(retention)) {
            throw new IllegalArgumentException("Cloud history retention must be 90 days");
        }
        if (retention.isNegative()) throw new IllegalArgumentException("History retention cannot be negative");
        this.db = db;
        this.clock = clock;
        this.issuer = issuer;
        this.retention = retention;
    }

    @Scheduled(fixedDelay = 60_000, initialDelay = 5000)
    void expire() {
        db.update("WITH expired AS (" + EXPIRED + """
                    AND EXISTS (SELECT FROM available_organisation_connections c
                                WHERE (c.issuer, c.org_id) = (r.issuer, r.org_id))
                    ORDER BY h.recorded_at, r.id LIMIT 256 FOR UPDATE OF r SKIP LOCKED
                )
                DELETE FROM access_requests r USING expired WHERE r.id = expired.id
                """, issuer, cutoff());
    }

    /** Called with the restored organisation locked, in the transaction that releases it. */
    public void expireRestored(String org) {
        db.update("DELETE FROM access_requests WHERE id IN (" + EXPIRED + " AND r.org_id = ?)", issuer, cutoff(), org);
    }

    private Timestamp cutoff() { return Timestamp.from(clock.instant().minus(retention)); }
}
