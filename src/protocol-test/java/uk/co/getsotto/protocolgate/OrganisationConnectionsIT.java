package uk.co.getsotto.protocolgate;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.crypto.KeyGenerator;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;
import uk.co.getsotto.access.SottoAccessApplication;
import uk.co.getsotto.access.identity.SottoIdentity;
import uk.co.getsotto.access.organisations.OrganisationConnections;

import static org.assertj.core.api.Assertions.*;
import static uk.co.getsotto.access.organisations.OrganisationConnections.State.*;
import static uk.co.getsotto.protocolgate.BrowserExchange.*;

class OrganisationConnectionsIT {
    private static final ProtocolFixture FIXTURE = ProtocolFixture.load();
    private static final URI SOTTO = FIXTURE.issuer().resolve("/");
    private static final URI SETUP = FIXTURE.callback().resolve("/access/setup");
    private static final String API = "/integrations/access/v1/orgs/";
    private static final Pattern CSRF = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"");

    @Test
    void recoversTheSameAttemptAndReconnectsTheSameTenant(@TempDir Path directory) throws Exception {
        var generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        Path keys = directory.resolve("keys");
        Files.writeString(keys, "current=test\ntest=" + Base64.getEncoder().encodeToString(generator.generateKey().getEncoded()));
        try (var pg = new PostgreSQLContainer("postgres@sha256:07abc3f43c9395b0bdbbab36bc25ddb0e8d83cd4fcafb5fb7d6abe14ff156dd8")
                .withDatabaseName("postgres").withUsername("postgres").withEnv("ACCESS_DB_PASSWORD", "fixture")
                .withCopyFileToContainer(MountableFile.forHostPath("scripts/provision-access.sql"), "/docker-entrypoint-initdb.d/access.sql");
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

    private static ConfigurableApplicationContext start(PostgreSQLContainer pg, Path keys) throws Exception {
        var settings = ProtocolFixture.JSON.readTree(Path.of(System.getProperty("sotto.protocol.connection")).toFile());
        Path deployment = Path.of(settings.required("deployment_key_path").asString());
        return new SpringApplicationBuilder(SottoAccessApplication.class).run(
                "--access.connections.enabled=true", "--access.connections.key-file=" + keys,
                "--access.sotto.enabled=true", "--access.sotto.issuer=" + FIXTURE.issuer(),
                "--access.sotto.callback=" + FIXTURE.callback(), "--access.sotto.client-id=" + FIXTURE.clientId(),
                "--access.sotto.private-key=" + deployment, "--access.sotto.public-key=" + deployment.resolveSibling("deployment.pub.pem"),
                "--server.address=127.0.0.1", "--server.port=" + SETUP.getPort(),
                "--server.ssl.key-store=" + Path.of(System.getProperty("sotto.protocol.callback-store")).toUri(),
                "--server.ssl.key-store-password=changeit",
                "--spring.datasource.url=jdbc:postgresql://" + pg.getHost() + ":" + pg.getMappedPort(5432) + "/sotto_access",
                "--spring.datasource.username=sotto_access", "--spring.datasource.password=fixture");
    }

    private record Owner(String cookie, SottoIdentity identity) {
        @Override public String toString() { return "Fixture owner"; }
    }

    private static Owner login(HttpClient browser, String who) throws Exception {
        var login = request(browser, SOTTO.resolve("/auth/github/login?redirect_uri=" + encode(SOTTO.toString())
                + "&state=organisation-setup"), null);
        String state = query(location(login)).get("state");
        var callback = request(browser, SOTTO.resolve("/auth/github/callback?state=" + encode(state) + "&code=" + who), null);
        String session = cookie(callback, "sotto_session");
        var me = request(browser, SOTTO.resolve("/auth/me"), session);
        return new Owner(session, new SottoIdentity(FIXTURE.issuer().toString(),
                ProtocolFixture.JSON.readTree(me.body()).required("user_id").asString()));
    }

    private static String createOrg(HttpClient browser, Owner owner) throws Exception {
        String org = UUID.randomUUID().toString();
        call(browser, SOTTO.resolve("/orgs"), "POST", owner.cookie(),
                "{\"id\":\"" + org + "\",\"enc_name\":\"AQID\",\"enc_org_key\":\"AQID\"}", 201);
        return org;
    }

    private static String handoff(HttpClient browser, Owner owner, String org, String action) throws Exception {
        var result = call(browser, SOTTO.resolve(API + org + "/connection/" + action), "POST", owner.cookie(), null, 200);
        URI url = URI.create(ProtocolFixture.JSON.readTree(result.body()).required("handoff_url").asString());
        assertThat(url.resolve("/access/setup")).isEqualTo(SETUP);
        assertThat(url.getPath()).isEqualTo(SETUP.getPath());
        return url.getFragment().split("=", 2)[1];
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

    private static HttpResponse<String> call(HttpClient browser, URI uri, String method, String cookie, String body,
            int status) throws Exception {
        var builder = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10)).header("Cookie", cookie);
        if (body != null) builder.header("Content-Type", "application/json");
        var req = builder.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(body)).build();
        var response = browser.send(req, HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).as("%s %s", method, uri.getPath()).isEqualTo(status);
        return response;
    }
}
