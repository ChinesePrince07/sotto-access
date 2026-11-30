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
class RequestRetention {
    private final JdbcTemplate db;
    private final Clock clock;
    private final String issuer;
    private final Duration retention;

    RequestRetention(JdbcTemplate db, Clock clock, @Value("${access.sotto.issuer}") String issuer,
            @Value("${access.history.retention:90d}") Duration retention) {
        if (retention.isNegative()) throw new IllegalArgumentException("History retention cannot be negative");
        this.db = db;
        this.clock = clock;
        this.issuer = issuer;
        this.retention = retention;
    }

    @Scheduled(fixedDelay = 60_000, initialDelay = 5000)
    void expire() {
        db.update("""
                WITH expired AS (
                    SELECT r.id FROM request_history h JOIN access_requests r ON r.id = h.request_id
                    WHERE r.issuer = ? AND h.state = r.state AND h.state NOT IN ('Pending', 'Approved')
                        AND h.recorded_at <= ?
                    ORDER BY h.recorded_at, r.id LIMIT 256 FOR UPDATE OF r SKIP LOCKED
                )
                DELETE FROM access_requests r USING expired WHERE r.id = expired.id
                """, issuer, Timestamp.from(clock.instant().minus(retention)));
    }
}
