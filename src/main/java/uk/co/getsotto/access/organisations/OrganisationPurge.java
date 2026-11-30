package uk.co.getsotto.access.organisations;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;
import uk.co.getsotto.access.sotto.ConnectionApi;
import uk.co.getsotto.access.sotto.SottoClient.Failure;

@Service
@ConditionalOnProperty(name = "access.connections.enabled", havingValue = "true")
class OrganisationPurge {
    private static final Logger LOG = LoggerFactory.getLogger(OrganisationPurge.class);
    private final String issuer;
    private final JdbcTemplate db;
    private final TransactionTemplate transaction;
    private final ConnectionApi sotto;

    OrganisationPurge(@Value("${access.sotto.issuer}") String issuer, JdbcTemplate db, TransactionTemplate transaction,
            ConnectionApi sotto) {
        this.issuer = issuer;
        this.db = db;
        this.transaction = transaction;
        this.sotto = sotto;
    }

    private record Due(String org, boolean confirmed) {}

    @Scheduled(scheduler = "organisationLifecycleScheduler", fixedDelay = 10_000, initialDelay = 5000)
    void checkDue() {
        for (int i = 0; i < 16; i++) {
            Due due = claim();
            if (due == null) return;
            try {
                if (!due.confirmed()) {
                    if (sotto.lifecycle(due.org()) != ConnectionApi.Lifecycle.PURGED) continue;
                    confirm(db, issuer, due.org());
                }
                removeConfirmed(due.org());
            } catch (Failure | DataAccessException | TransactionException failure) {
                LOG.warn("Organisation deletion check deferred for {}", due.org());
            }
        }
    }

    private Due claim() {
        return db.query("""
                WITH due AS (
                    SELECT issuer, org_id FROM available_organisation_connections WHERE issuer = ? AND next_lifecycle_check <= now()
                    ORDER BY next_lifecycle_check, org_id LIMIT 1 FOR UPDATE SKIP LOCKED
                )
                UPDATE organisation_connections c SET next_lifecycle_check = now() +
                    CASE WHEN c.purge_confirmed THEN interval '1 minute' ELSE interval '15 minutes' END
                FROM due WHERE c.issuer = due.issuer AND c.org_id = due.org_id
                RETURNING c.org_id, c.purge_confirmed
                """, rs -> rs.next() ? new Due(rs.getString(1), rs.getBoolean(2)) : null, issuer);
    }

    static void confirm(JdbcTemplate db, String issuer, String org) {
        // Commit the denial before deleting children. A failed cascade or a restart must keep readers out.
        db.update("""
                UPDATE organisation_connections SET purge_confirmed = true, next_lifecycle_check = now(),
                    active_attempt = NULL, connection_id = NULL, key_id = NULL, credential = NULL
                WHERE issuer = ? AND org_id = ? AND NOT purge_confirmed
                """, issuer, org);
    }

    void removeConfirmed(String org) {
        transaction.executeWithoutResult(tx -> {
            // A redeemed setup may still be creating its first local row. Drain it before removing the parent.
            db.query("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", (rs, i) -> 0, issuer);
            db.update("DELETE FROM organisation_connections WHERE issuer = ? AND org_id = ? AND purge_confirmed", issuer, org);
        });
    }
}
