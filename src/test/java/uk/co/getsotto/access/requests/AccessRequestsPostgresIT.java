package uk.co.getsotto.access.requests;

import java.sql.Connection;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.postgresql.PostgreSQLContainer;
import uk.co.getsotto.access.identity.SottoIdentity;
import uk.co.getsotto.access.organisations.OrganisationConnections;
import uk.co.getsotto.access.sotto.ConnectionApi;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class AccessRequestsPostgresIT {
    private static final PostgreSQLContainer PG = new PostgreSQLContainer(
            "postgres@sha256:07abc3f43c9395b0bdbbab36bc25ddb0e8d83cd4fcafb5fb7d6abe14ff156dd8");
    private static DriverManagerDataSource source;
    private static JdbcTemplate db;
    private final OrganisationConnections connections = mock(OrganisationConnections.class);
    private final SottoIdentity actor = new SottoIdentity("https://sotto.test/integrations/access/oidc", "alice");
    private final String org = UUID.randomUUID().toString();
    private final UUID attempt = UUID.randomUUID();
    private AccessRequests requests;

    @BeforeAll
    static void migrate() {
        PG.start();
        source = new DriverManagerDataSource(PG.getJdbcUrl(), PG.getUsername(), PG.getPassword());
        Flyway.configure().dataSource(source).defaultSchema("access").load().migrate();
        source.setSchema("access");
        db = new JdbcTemplate(source);
    }

    @AfterAll
    static void stop() { PG.stop(); }

    @BeforeEach
    void publish() throws Exception {
        db.update("""
                INSERT INTO organisation_connections (issuer, org_id, active_attempt, connection_id, key_id, credential)
                VALUES (?, ?, ?, ?, 'test', decode('00','hex'))
                """, actor.issuer(), org, attempt, UUID.randomUUID());
        db.update("INSERT INTO environment_publications (issuer, org_id, env_id, label) VALUES (?, ?, 'env', 'Payments')",
                actor.issuer(), org);
        authorise(actor, ConnectionApi.Role.MEMBER);
        ready(true, false, true);
        requests = new AccessRequests(connections, db, new TransactionTemplate(new DataSourceTransactionManager(source)));
    }

    private ConnectionApi.Membership authorise(SottoIdentity viewer, ConnectionApi.Role role) {
        var membership = mock(ConnectionApi.Membership.class);
        when(membership.role()).thenReturn(role);
        when(connections.requireMember(org, viewer)).thenReturn(new OrganisationConnections.Member(actor.issuer(), org, attempt, membership));
        return membership;
    }

    private void ready(boolean member, boolean granted, boolean reviewer) throws Exception {
        when(connections.readiness(org, actor, "env")).thenReturn(new OrganisationConnections.ReadinessCheck(attempt,
                Optional.of(new ConnectionApi.Readiness(member, granted, reviewer))));
    }

    @Test
    void concurrentSubmissionsCommitOneRequestAndOneImmutableTransition() throws Exception {
        AccessRequests.Open open;
        try (var workers = Executors.newFixedThreadPool(2); Connection blocker = source.getConnection()) {
            blocker.setAutoCommit(false);
            try (var statement = blocker.createStatement()) {
                // Hold both inserts after their initial open request reads, forcing the unique index race.
                statement.execute("LOCK access_requests IN SHARE MODE");
                Callable<AccessRequests.Open> submit = () -> requests.submit(actor, org, "env", "handover").open();
                var first = workers.submit(submit);
                var second = workers.submit(submit);
                try {
                    var deadline = Instant.now().plus(Duration.ofSeconds(10));
                    int waiting;
                    do {
                        waiting = db.queryForObject("""
                                SELECT count(*) FROM pg_locks WHERE relation = 'access_requests'::regclass
                                AND mode = 'RowExclusiveLock' AND NOT granted
                                """, Integer.class);
                        if (waiting < 2) Thread.sleep(10);
                    } while (waiting < 2 && Instant.now().isBefore(deadline));
                    assertThat(waiting).isEqualTo(2);
                } finally {
                    blocker.rollback();
                }
                open = first.get(10, TimeUnit.SECONDS);
                assertThat(second.get(10, TimeUnit.SECONDS)).isEqualTo(open);
            }
        }
        var detail = requests.detail(actor, open.id());
        assertThat(detail.request().reason()).isEqualTo("handover");
        assertThat(detail.history()).singleElement().satisfies(e -> {
            assertThat(e.state()).isEqualTo("Pending");
            assertThat(e.actor()).isEqualTo("alice");
        });
        for (String sql : new String[]{"UPDATE request_history SET state='Approved' WHERE request_id=?",
                "DELETE FROM request_history WHERE request_id=?"}) {
            assertThatThrownBy(() -> db.update(sql, open.id())).isInstanceOf(DataAccessException.class);
        }
        db.update("UPDATE access_requests SET state='Approved' WHERE id=?", open.id());
        assertThat(requests.submit(actor, org, "env", "replacement").open()).isEqualTo(new AccessRequests.Open(open.id(), "Approved"));
        ready(true, false, false);
        assertThat(requests.inspect(actor, org, "env").open().id()).isEqualTo(open.id());
        db.update("UPDATE access_requests SET state='Closed' WHERE id=?", open.id());
        ready(true, false, true);
        assertThat(requests.submit(actor, org, "env", null).open().id()).isNotEqualTo(open.id());
        db.update("DELETE FROM access_requests WHERE id=?", open.id());
        assertThat(db.queryForObject("SELECT count(*) FROM request_history WHERE request_id=?", Integer.class, open.id())).isZero();
    }

    @Test
    void checksReadinessAgainAndWithholdsUnavailableOrUnpublishedEnvironments() throws Exception {
        assertThat(requests.inspect(actor, org, "env").canSubmit()).isTrue();
        ready(true, false, false);
        assertThat(requests.submit(actor, org, "env", null).reviewerAvailable()).isFalse();
        ready(true, true, true);
        assertThat(requests.submit(actor, org, "env", null).grantPresent()).isTrue();
        ready(false, false, true);
        assertThatThrownBy(() -> requests.submit(actor, org, "env", null)).isInstanceOf(AccessDeniedException.class);
        when(connections.readiness(org, actor, "env")).thenReturn(new OrganisationConnections.ReadinessCheck(attempt, Optional.empty()));
        assertThatThrownBy(() -> requests.inspect(actor, org, "env")).isInstanceOf(AccessRequests.Missing.class);
        ready(true, false, true);
        db.update("UPDATE environment_publications SET published=false WHERE org_id=?", org);
        assertThatThrownBy(() -> requests.submit(actor, org, "env", null)).isInstanceOf(AccessRequests.Missing.class);
        when(connections.readiness(org, actor, "env")).thenThrow(new OrganisationConnections.MetadataUnavailable());
        assertThatThrownBy(() -> requests.submit(actor, org, "env", null)).isInstanceOf(OrganisationConnections.MetadataUnavailable.class);
        assertThat(db.queryForObject("SELECT count(*) FROM access_requests WHERE org_id=?", Integer.class, org)).isZero();
    }

    @Test
    void enforcesReasonLimitsAndViewerScope() throws Exception {
        for (String bad : new String[]{"x".repeat(501), "nul\0byte"}) {
            assertThat(requests.submit(actor, org, "env", bad).problem()).isNotBlank();
        }
        String reason = "🌱".repeat(500);
        UUID id = requests.submit(actor, org, "env", reason).open().id();
        var viewer = new SottoIdentity(actor.issuer(), "bob");
        var role = authorise(viewer, ConnectionApi.Role.ADMIN);
        assertThat(requests.detail(viewer, id).request().reason()).isEqualTo(reason);
        when(role.role()).thenReturn(ConnectionApi.Role.MEMBER);
        assertThatThrownBy(() -> requests.detail(viewer, id)).isInstanceOf(AccessRequests.Missing.class);
        when(connections.requireMember(org, actor)).thenThrow(new AccessDeniedException("membership removed"));
        assertThatThrownBy(() -> requests.detail(actor, id)).isInstanceOf(AccessRequests.Missing.class);
        assertThatThrownBy(() -> requests.detail(new SottoIdentity("https://other.test", "alice"), id))
                .isInstanceOf(AccessRequests.Missing.class);
    }

    @Test
    void rollsBackTheRequestWhenItsFirstHistoryEntryFails() {
        db.execute("ALTER TABLE request_history ADD CONSTRAINT deny_initial_entry CHECK (false) NOT VALID");
        try {
            assertThatThrownBy(() -> requests.submit(actor, org, "env", null)).isInstanceOf(DataAccessException.class);
            assertThat(db.queryForObject("SELECT count(*) FROM access_requests WHERE org_id=?", Integer.class, org)).isZero();
        } finally {
            db.execute("ALTER TABLE request_history DROP CONSTRAINT deny_initial_entry");
        }
    }
}
