package uk.co.getsotto.protocolgate;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;
import org.springframework.transaction.support.TransactionTemplate;
import uk.co.getsotto.access.organisations.OrganisationConnections;
import uk.co.getsotto.access.sotto.ConnectionApi;
import uk.co.getsotto.access.sotto.SottoClient;

import static org.assertj.core.api.Assertions.*;
import static org.awaitility.Awaitility.await;
import static uk.co.getsotto.protocolgate.ConnectedFixture.*;

class OrganisationPurgeIT {
    @Test
    void removesOnlyTheDisconnectedOrganisationDeletedWhileAccessWasOffline(@TempDir Path directory) throws Exception {
        Path keys = keyring(directory);
        try (var pg = postgres(); var browser = FIXTURE.httpClient()) {
            pg.start();
            Owner owner = login(browser, "fixture-alice");
            String removed = createOrg(browser, owner);
            String survivor = createOrg(browser, owner);
            String unlinked = createOrg(browser, owner);
            UUID removedRequest, retainedRequest;
            try (var app = start(pg, keys)) {
                var connections = app.getBean(OrganisationConnections.class);
                var db = app.getBean(JdbcTemplate.class);
                for (String org : List.of(removed, survivor)) {
                    assertThat(connections.resume(connections.stage(handoff(browser, owner, org, "enable"))))
                            .isEqualTo(OrganisationConnections.State.ACTIVE);
                    connections.stage(handoff(browser, owner, org, "rotate"));
                }
                removedRequest = recordHistory(db, removed);
                retainedRequest = recordHistory(db, survivor);
                var api = app.getBean(ConnectionApi.class);
                assertThatThrownBy(() -> api.lifecycle(unlinked)).isInstanceOfSatisfying(SottoClient.Failure.class,
                        f -> assertThat(f.kind()).isEqualTo(SottoClient.Kind.NOT_FOUND));
                call(browser, SOTTO.resolve(API + removed + "/connection"), "DELETE", owner.cookie(), null, 204);
                assertThat(connections.forMember(removed, owner.identity())).isEqualTo(OrganisationConnections.State.FORBIDDEN);
                assertThat(db.queryForObject("SELECT credential IS NULL FROM organisation_connections WHERE org_id = ?", Boolean.class, removed)).isTrue();
                assertRecords(db, removed, removedRequest, 1);
            }

            call(browser, SOTTO.resolve("/orgs/" + removed + "/deletion"), "POST", owner.cookie(),
                    "{\"confirm_org_id\":\"" + removed + "\",\"acknowledge_subscription_cancellation\":true}", 202);
            completeFixtureDeletion(removed);
            var local = new JdbcTemplate(new DriverManagerDataSource("jdbc:postgresql://" + pg.getHost() + ":" +
                    pg.getMappedPort(5432) + "/sotto_access?currentSchema=access", "sotto_access", "fixture"));
            assertRecords(local, removed, removedRequest, 1);
            local.update("UPDATE organisation_connections SET next_lifecycle_check = 'infinity' WHERE org_id = ?", removed);

            try (var app = start(pg, keys)) {
                var db = app.getBean(JdbcTemplate.class);
                app.getBean(TransactionTemplate.class).executeWithoutResult(tx -> {
                    // Hold a setup lock so the scheduled purge waits, as it would during a slow redemption.
                    db.query("SELECT pg_advisory_xact_lock_shared(hashtextextended(?, 0))", (rs, i) -> 0, FIXTURE.issuer().toString());
                    local.update("UPDATE organisation_connections SET next_lifecycle_check = now() WHERE org_id = ?", removed);
                    await().pollInSameThread().atMost(Duration.ofSeconds(45)).until(() -> db.queryForObject("""
                            SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
                                AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))
                            """, Boolean.class));
                    var shared = app.getBean("taskScheduler", ThreadPoolTaskScheduler.class);
                    var bothRunning = new CyclicBarrier(2);
                    Callable<Integer> job = () -> bothRunning.await(5, TimeUnit.SECONDS);
                    var recovery = shared.submit(job);
                    var retention = shared.submit(job);
                    assertThat(recovery).succeedsWithin(Duration.ofSeconds(8));
                    assertThat(retention).succeedsWithin(Duration.ofSeconds(8));
                });
                await().atMost(Duration.ofSeconds(45)).until(() -> db.queryForObject(
                        "SELECT count(*) FROM organisation_connections WHERE org_id = ?", Integer.class, removed) == 0);
                assertRecords(db, removed, removedRequest, 0);
                assertRecords(db, survivor, retainedRequest, 1);
                assertThat(db.queryForObject("SELECT reason FROM access_requests WHERE id = ?", String.class, retainedRequest))
                        .isEqualTo("private reason");
                assertThat(app.getBean(OrganisationConnections.class).forMember(survivor, owner.identity()))
                        .isEqualTo(OrganisationConnections.State.ACTIVE);
            }
        }
    }

    private static UUID recordHistory(JdbcTemplate db, String org) {
        UUID id = UUID.randomUUID();
        String issuer = FIXTURE.issuer().toString();
        db.update("INSERT INTO environment_publications (issuer, org_id, env_id, label) VALUES (?, ?, 'env', 'Payroll')", issuer, org);
        db.update("""
                INSERT INTO access_requests (id, issuer, org_id, env_id, requester_id, label, reason, state)
                VALUES (?, ?, ?, 'env', 'member', 'Payroll', 'private reason', 'Declined')
                """, id, issuer, org);
        db.update("INSERT INTO request_history (request_id, state, actor_id) VALUES (?, 'Declined', 'reviewer')", id);
        return id;
    }

    private static void completeFixtureDeletion(String org) throws Exception {
        URI fixture = URI.create(Files.readString(Path.of(System.getProperty("sotto.protocol.fixture-db-file"))).strip());
        assertThat(fixture.getHost()).isEqualTo("127.0.0.1");
        assertThat(fixture.getPath()).isEqualTo("/postgres");
        String[] login = fixture.getUserInfo().split(":", 2);
        var upstream = new JdbcTemplate(new DriverManagerDataSource("jdbc:postgresql://127.0.0.1:" + fixture.getPort() + "/postgres",
                login[0], login[1]));
        await().atMost(Duration.ofSeconds(60)).until(() -> upstream.update("""
                UPDATE organization_deletions SET requested_at = clock_timestamp() - interval '32 days',
                    purge_after = clock_timestamp() - interval '1 day' WHERE org_id = ? AND state = 'retention'
                """, org) == 1);
        await().atMost(Duration.ofSeconds(60)).until(() -> upstream.queryForObject(
                "SELECT state = 'completed' FROM organization_deletions WHERE org_id = ?", Boolean.class, org));
    }

    private static void assertRecords(JdbcTemplate db, String org, UUID request, int expected) {
        for (String table : List.of("organisation_connections", "connection_attempts", "environment_publications", "access_requests")) {
            assertThat(db.queryForObject("SELECT count(*) FROM " + table + " WHERE org_id = ?", Integer.class, org)).as(table).isEqualTo(expected);
        }
        assertThat(db.queryForObject("SELECT count(*) FROM request_history WHERE request_id = ?", Integer.class, request)).isEqualTo(expected);
    }
}
