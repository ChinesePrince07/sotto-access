package uk.co.getsotto.protocolgate;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import uk.co.getsotto.access.organisations.OrganisationConnections;
import uk.co.getsotto.access.sotto.ConnectionApi;
import uk.co.getsotto.access.sotto.SottoClient;

import static org.assertj.core.api.Assertions.*;
import static uk.co.getsotto.access.organisations.OrganisationConnections.State.*;
import static uk.co.getsotto.protocolgate.BrowserExchange.*;
import static uk.co.getsotto.protocolgate.ConnectedFixture.*;

class OrganisationConnectionsIT {
    @Test
    void discardsAnUnlinkedSetupOnlyAfterItsLastAttemptEnds(@TempDir Path directory) throws Exception {
        try (var pg = postgres(); var browser = FIXTURE.httpClient()) {
            pg.start();
            try (var app = start(pg, keyring(directory))) {
                var service = app.getBean(OrganisationConnections.class);
                var db = app.getBean(JdbcTemplate.class);
                var owner = login(browser, "fixture-owner");
                String org = createOrg(browser, owner);
                var superseded = service.stage(handoff(browser, owner, org, "enable"));
                var replacement = service.stage(handoff(browser, owner, org, "enable"));
                assertThat(service.resume(superseded)).isEqualTo(RESTART);
                assertThat(db.queryForList("SELECT attempt_id FROM connection_attempts WHERE org_id = ?", UUID.class, org))
                        .containsExactly(replacement.id());

                call(browser, SOTTO.resolve(API + org + "/connection"), "DELETE", owner.cookie(), null, 204);
                assertThatThrownBy(() -> app.getBean(ConnectionApi.class).lifecycle(org))
                        .isInstanceOfSatisfying(SottoClient.Failure.class, failure -> assertThat(failure.kind()).isEqualTo(SottoClient.Kind.NOT_FOUND));
                service.retryPending();
                assertThat(db.queryForObject("SELECT count(*) FROM organisation_connections WHERE org_id = ?", Integer.class, org)).isZero();
                assertThat(service.resume(replacement)).isEqualTo(RESTART);
                assertThat(service.resume(service.stage(handoff(browser, owner, org, "enable")))).isEqualTo(ACTIVE);
            }
        }
    }

    @Test
    void recoversTheSameAttemptAndReconnectsTheSameTenant(@TempDir Path directory) throws Exception {
        Path keys = keyring(directory);
        try (var pg = postgres();
                var browser = FIXTURE.httpClient()) {
            pg.start();
            Owner alice = login(browser, "fixture-alice");
            Owner bob = login(browser, "fixture-bob");
            String org = createOrg(browser, alice);
            String other = createOrg(browser, bob);
            OrganisationConnections.Attempt rotation;
            try (var app = start(pg, keys)) {
                var service = app.getBean(OrganisationConnections.class);
                var db = app.getBean(JdbcTemplate.class);
                completeInBrowser(browser, handoff(browser, alice, org, "enable"), db);
                var first = new OrganisationConnections.Attempt(org, db.queryForObject(
                        "SELECT active_attempt FROM organisation_connections WHERE org_id = ?", UUID.class, org));
                var second = service.stage(handoff(browser, bob, other, "enable"));
                assertThat(service.resume(second)).isEqualTo(ACTIVE);
                assertThat(service.forMember(org, alice.identity())).isEqualTo(ACTIVE);
                assertThat(service.forMember(org, bob.identity())).isEqualTo(FORBIDDEN);
                assertThat(service.forMember(other, alice.identity())).isEqualTo(FORBIDDEN);

                rotation = service.stage(handoff(browser, alice, org, "rotate"));
                assertThat(service.forMember(org, alice.identity())).isEqualTo(ACTIVE);
                // Lose Access's local commit after Sotto has accepted confirmation.
                db.execute("ALTER TABLE organisation_connections ADD CONSTRAINT lost_confirmation CHECK (active_attempt <> '" + rotation.id() + "')");
                var healthy = service.stage(handoff(browser, bob, other, "rotate"));
                service.retryPending();
                assertThat(db.queryForObject("SELECT retry_at > now() FROM connection_attempts WHERE attempt_id = ?", Boolean.class, rotation.id())).isTrue();
                assertThat(db.queryForObject("SELECT active_attempt FROM organisation_connections WHERE org_id = ?", UUID.class, other)).isEqualTo(healthy.id());
                assertThat(db.queryForObject("SELECT verified FROM connection_attempts WHERE attempt_id = ?", Boolean.class, rotation.id())).isTrue();
                assertThat(service.forMember(org, alice.identity())).isEqualTo(UNAVAILABLE);
                assertThat(service.resume(first)).isEqualTo(RESTART);
            }
            OrganisationConnections.Attempt revoked;
            try (var app = start(pg, keys)) {
                var service = app.getBean(OrganisationConnections.class);
                var db = app.getBean(JdbcTemplate.class);
                db.execute("ALTER TABLE organisation_connections DROP CONSTRAINT lost_confirmation");
                // Restore the earlier staged snapshot while Sotto still has the confirmed receipt.
                db.update("UPDATE connection_attempts SET verified = false, retry_at = now() WHERE attempt_id = ?", rotation.id());
                service.retryPending();
                assertThat(service.forMember(org, alice.identity())).isEqualTo(ACTIVE);
                assertThat(service.resume(rotation)).isEqualTo(ACTIVE);
                revoked = service.stage(handoff(browser, alice, org, "rotate"));
            }
            call(browser, SOTTO.resolve(API + org + "/connection"), "DELETE", alice.cookie(), null, 204);
            try (var app = start(pg, keys)) {
                var service = app.getBean(OrganisationConnections.class);
                assertThat(service.resume(revoked)).isEqualTo(RESTART);
                assertThat(service.forMember(org, bob.identity())).isEqualTo(FORBIDDEN);
                assertThat(service.forMember(org, alice.identity())).isEqualTo(FORBIDDEN);
                assertThat(service.resume(rotation)).isEqualTo(PAUSED);
                assertThat(service.forMember(other, bob.identity())).isEqualTo(ACTIVE);
                var reconnect = service.stage(handoff(browser, alice, org, "enable"));
                assertThat(service.resume(reconnect)).isEqualTo(ACTIVE);
                assertThat(service.resume(revoked)).isEqualTo(RESTART);
                assertThat(service.forMember(org, alice.identity())).isEqualTo(ACTIVE);
                assertThat(service.forMember(org, bob.identity())).isEqualTo(FORBIDDEN);
                assertThat(app.getBean(JdbcTemplate.class).queryForObject("SELECT count(*) FROM organisation_connections", Integer.class)).isEqualTo(2);
            }
        }
    }

    private static void completeInBrowser(HttpClient browser, String code, JdbcTemplate db) throws Exception {
        var page = request(browser, SETUP, null);
        var csrf = CSRF.matcher(page.body());
        assertThat(csrf.find()).isTrue();
        String session = cookie(page, "SOTTO_ACCESS_SESSION");
        var post = HttpRequest.newBuilder(SETUP).timeout(Duration.ofSeconds(10))
                .header("Cookie", session).header("Content-Type", "application/x-www-form-urlencoded");
        var noCsrf = post.POST(HttpRequest.BodyPublishers.ofString("code=" + encode(code))).build();
        assertThat(browser.send(noCsrf, HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(403);
        var withCsrf = post.POST(HttpRequest.BodyPublishers.ofString("code=" + encode(code) + "&_csrf=" + encode(csrf.group(1)))).build();
        db.execute("ALTER TABLE organisation_connections ADD CONSTRAINT fail_first_commit CHECK (active_attempt IS NULL)");
        var result = browser.send(withCsrf, HttpResponse.BodyHandlers.ofString());
        assertThat(result.statusCode()).isEqualTo(303);
        URI receipt = SETUP.resolve(location(result));
        assertThat(receipt.getPath()).startsWith("/access/setup/results/");
        var interrupted = request(browser, receipt, session);
        assertThat(interrupted.body()).contains("Retry setup").doesNotContain(code);
        var retryCsrf = CSRF.matcher(interrupted.body());
        assertThat(retryCsrf.find()).isTrue();
        db.execute("ALTER TABLE organisation_connections DROP CONSTRAINT fail_first_commit");
        var retry = HttpRequest.newBuilder(SETUP.resolve("/access/setup/retry")).timeout(Duration.ofSeconds(10))
                .header("Cookie", session).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("id=" + receipt.getPath().substring(receipt.getPath().lastIndexOf('/') + 1)
                        + "&_csrf=" + encode(retryCsrf.group(1)))).build();
        assertThat(browser.send(retry, HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(303);
        assertThat(request(browser, receipt, session).body()).contains("Sotto confirmed this setup.").doesNotContain(code);
        assertThat(request(browser, receipt, null).statusCode()).isEqualTo(404);
        var duplicate = browser.send(withCsrf, HttpResponse.BodyHandlers.ofString());
        assertThat(duplicate.statusCode()).isEqualTo(303);
        assertThat(SETUP.resolve(location(duplicate))).isEqualTo(receipt);
    }

}
