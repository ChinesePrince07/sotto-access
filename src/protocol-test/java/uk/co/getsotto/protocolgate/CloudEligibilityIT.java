package uk.co.getsotto.protocolgate;

import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.List;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import uk.co.getsotto.access.sotto.ConnectionApi;
import uk.co.getsotto.access.sotto.SottoClient;

import static org.assertj.core.api.Assertions.*;
import static org.awaitility.Awaitility.await;
import static uk.co.getsotto.protocolgate.BrowserExchange.*;
import static uk.co.getsotto.protocolgate.ConnectedFixture.*;

class CloudEligibilityIT {
    @Test
    void qualifiesTheOptInWorkflowAcrossCoverageChangesAndOutages(@TempDir Path temp) throws Exception {
        Path fixture = Path.of(System.getProperty("sotto.protocol.cloud-fixture"));
        URI database = URI.create(Files.readString(fixture.resolve("cloud-db")));
        String[] auth = database.getUserInfo().split(":", 2);
        var upstream = new JdbcTemplate(new DriverManagerDataSource(
                "jdbc:postgresql://" + database.getHost() + ":" + database.getPort() + database.getPath(), auth[0], auth[1]));

        try (var pg = postgres(); var api = FIXTURE.httpClient()) {
            pg.start();
            Owner owner = login(api, "cloud-owner");
            Owner reviewer = login(api, "cloud-reviewer");
            Owner member = login(api, "cloud-member");
            Owner outsider = login(api, "cloud-outsider");
            String org = createOrg(api, owner);
            String otherOrg = createOrg(api, owner);
            for (String candidate : List.of(org, otherOrg)) {
                URI members = SOTTO.resolve("/orgs/" + candidate + "/members");
                addMember(api, owner, members, member);
                call(api, members, "POST", owner.cookie(),
                        "{\"role\":\"admin\",\"user_id\":\"" + reviewer.identity().userId() + "\"}", 201);
            }
            addMember(api, owner, SOTTO.resolve("/orgs/" + otherOrg + "/members"), outsider);
            String first = createEnvironment(api, owner, org);
            String second = createEnvironment(api, owner, org);
            String grantEnvironment = createEnvironment(api, owner, org);
            URI catalogue = SETUP.resolve("/orgs/" + org + "/environments");
            URI environment = URI.create(catalogue + "/" + first);
            URI pendingEnvironment = URI.create(catalogue + "/" + second);
            URI grantPage = URI.create(catalogue + "/" + grantEnvironment);
            URI queue = SETUP.resolve("/orgs/" + org + "/reviews");

            var keys = keyring(temp);
            for (Owner person : List.of(owner, reviewer, member, outsider)) {
                seedCoverage(upstream, person.identity().userId());
            }
            setPilotOrganisations(fixture, org + "," + otherOrg);
            await().ignoreExceptions().atMost(Duration.ofSeconds(45)).until(() -> {
                var result = request(api, SOTTO.resolve("/server/info"), null);
                return result.statusCode() == 200
                        && ProtocolFixture.JSON.readTree(result.body()).path("deployment_mode").asString("").equals("cloud");
            });

            URI entry = SOTTO.resolve(API + org + "/entry");
            URI otherEntry = SOTTO.resolve(API + otherOrg + "/entry");
            URI grantRequest;
            URI pending;
            try (var app = startCloud(pg, keys); var ownerWeb = browser(); var memberWeb = browser();
                    var reviewerWeb = browser(); var outsiderWeb = browser()) {
                assertThat(request(api, entry, member.cookie()).statusCode()).isEqualTo(404);
                call(api, SOTTO.resolve(API + org + "/connection/enable"), "POST", reviewer.cookie(), null, 403);
                enableInBrowser(api, ownerWeb, owner, org);
                assertLaunch(api, member, org, entry);
                assertThat(request(api, otherEntry, member.cookie()).statusCode()).isEqualTo(404);
                var otherStatus = call(api, SOTTO.resolve(API + otherOrg + "/connection"), "GET", owner.cookie(), null, 200);
                var other = ProtocolFixture.JSON.readTree(otherStatus.body());
                assertThat(other.required("pilot_admitted").asBoolean()).isTrue();
                assertThat(other.required("connection").asString()).isEqualTo("disconnected");

                // Cloud publication is disabled. Start the workflow with the pilot's existing catalogue.
                var db = app.getBean(JdbcTemplate.class);
                for (String[] publication : List.of(new String[]{first, "Payments"}, new String[]{second, "Reporting"},
                        new String[]{grantEnvironment, "Releases"})) {
                    db.update("INSERT INTO environment_publications (issuer, org_id, env_id, label) VALUES (?, ?, ?, ?)",
                            FIXTURE.issuer().toString(), org, publication[0], publication[1]);
                }
                String memberToken = csrf(signInAt(memberWeb, member, environment).body());
                var submitted = submit(memberWeb, URI.create(environment + "/requests"), memberToken, "private handover");
                assertThat(submitted.statusCode()).isEqualTo(303);
                URI approved = SETUP.resolve(location(submitted));
                pending = requestAccess(memberWeb, pendingEnvironment, memberToken);
                assertThat(request(memberWeb, approved, null).body()).contains("Copy request link");
                String reviewerToken = csrf(signInAt(reviewerWeb, reviewer, approved).body());
                assertThat(action(reviewerWeb, approved, reviewerToken, "approve").statusCode()).isEqualTo(303);

                var otherCatalogue = request(memberWeb, SETUP.resolve("/orgs/" + otherOrg + "/environments"), null);
                assertThat(otherCatalogue.statusCode()).isEqualTo(403);
                assertThat(otherCatalogue.body()).doesNotContain("Payments", "Reporting", "Releases");
                var foreign = signInAt(outsiderWeb, outsider, approved, 404);
                assertThat(foreign.body()).doesNotContain("private handover", "Payments");
                grantRequest = requestAccess(memberWeb, grantPage, memberToken);
                assertThat(action(reviewerWeb, grantRequest, reviewerToken, "approve").statusCode()).isEqualTo(303);
                assertThat(request(memberWeb, grantRequest, null).body()).contains("<dd>Approved</dd>");

                setPilotOrganisations(fixture, "@offline");
                await().atMost(Duration.ofSeconds(30)).until(() -> request(api, SOTTO.resolve("/server/info"), null)
                        .statusCode() == 502);
                var unreachable = request(memberWeb, approved, null);
                assertThat(unreachable.statusCode()).isEqualTo(503);
                assertThat(unreachable.body()).doesNotContain("private handover", "Payments");
                setPilotOrganisations(fixture, org + "," + otherOrg);
                await().atMost(Duration.ofSeconds(45)).until(() -> request(api, entry, member.cookie()).statusCode() == 200);
                assertThat(request(memberWeb, approved, null).body()).contains("private handover");

                for (Owner person : List.of(reviewer, member)) setCoverageEnd(upstream, person.identity().userId(), 1);
                var exportView = request(memberWeb, approved, null);
                assertThat(exportView.statusCode()).isEqualTo(200);
                assertThat(exportView.body()).contains("private handover", "Withdraw request");
                assertThat(request(memberWeb, pendingEnvironment, null).body()).doesNotContain("Request access for myself");
                assertThat(submit(memberWeb, URI.create(environment + "/requests"), memberToken, "blocked").statusCode()).isEqualTo(403);
                var queueView = request(reviewerWeb, queue, null);
                assertThat(queueView.statusCode()).isEqualTo(200);
                assertThat(queueView.body()).contains("Reporting", "Review actions are unavailable");
                assertThat(request(reviewerWeb, pending, null).body()).doesNotContain("Approve request", "Decline request");
                assertThat(action(reviewerWeb, pending, reviewerToken, "approve").statusCode()).isEqualTo(403);
                assertThat(action(reviewerWeb, approved, reviewerToken, "withdraw").statusCode()).isEqualTo(403);
                assertThat(action(memberWeb, approved, memberToken, "withdraw").statusCode()).isEqualTo(303);
                assertThat(request(memberWeb, approved, null).body()).contains("<strong>Approved</strong>", "<strong>Withdrawn</strong>");

                setCoverageEnd(upstream, member.identity().userId(), 31);
                var expired = request(memberWeb, approved, null);
                assertThat(expired.statusCode()).isEqualTo(403);
                assertThat(expired.body()).doesNotContain("private handover", "Payments", "Withdrawn");
                assertThat(action(memberWeb, pending, memberToken, "withdraw").statusCode()).isEqualTo(403);

                String reviewerId = reviewer.identity().userId();
                upstream.update("DELETE FROM cloud_coverage_revision_facts WHERE beneficiary_id = ?", reviewerId);
                upstream.update("""
                        UPDATE cloud_coverage_revisions SET status = 'unavailable', fact_count = 0,
                            unavailable_reason = 'needs_reconciliation' WHERE beneficiary_id = ?
                        """, reviewerId);
                var unavailable = request(reviewerWeb, approved, null);
                assertThat(unavailable.statusCode()).isEqualTo(503);
                assertThat(unavailable.body()).doesNotContain("private handover", "Payments");
                assertThat(request(reviewerWeb, queue, null).statusCode()).isEqualTo(503);
                assertThat(action(reviewerWeb, pending, reviewerToken, "approve").statusCode()).isEqualTo(503);

                setPilotOrganisations(fixture, "");
                var lifecycle = app.getBean(ConnectionApi.class);
                await().ignoreExceptions().atMost(Duration.ofSeconds(45)).until(() -> {
                    if (request(api, entry, member.cookie()).statusCode() != 404) return false;
                    var paused = request(memberWeb, approved, null);
                    return paused.statusCode() == 503 && lifecycle.lifecycle(org) == ConnectionApi.Lifecycle.CONNECTED
                            && !paused.body().contains("private handover") && !paused.body().contains("Payments");
                });
                setPilotOrganisations(fixture, org + "," + otherOrg);
                await().atMost(Duration.ofSeconds(45)).until(() -> request(api, entry, member.cookie()).statusCode() == 200);
            }

            assertThatThrownBy(() -> request(api, SETUP, null)).isInstanceOf(ConnectException.class);
            setCoverageEnd(upstream, member.identity().userId(), -1);
            for (String target : List.of(grantEnvironment, second)) {
                call(api, SOTTO.resolve("/environments/" + target + "/grants"), "POST", owner.cookie(),
                        "{\"user_id\":\"" + member.identity().userId() + "\",\"enc_vault_key\":\"AQID\"}", 200);
                var grant = call(api, SOTTO.resolve("/environments/" + target + "/grant"), "GET", member.cookie(), null, 200);
                assertThat(ProtocolFixture.JSON.readTree(grant.body()).required("enc_vault_key").asString()).isEqualTo("AQID");
            }

            ConnectionApi.Stage active;
            try (var app = startCloud(pg, keys); var ownerWeb = browser()) {
                var history = signInAt(ownerWeb, owner, grantRequest);
                assertThat(history.body()).contains("<strong>Approved</strong>");
                await().atMost(Duration.ofSeconds(30)).untilAsserted(() -> {
                    var refreshed = request(ownerWeb, grantRequest, null);
                    assertThat(refreshed.statusCode()).isEqualTo(200);
                    assertThat(refreshed.body()).contains("<dd>Fulfilled</dd>", "<strong>Approved</strong>");
                    var shortcut = request(ownerWeb, pending, null);
                    assertThat(shortcut.statusCode()).isEqualTo(200);
                    assertThat(shortcut.body()).contains("<dd>Access already granted</dd>").doesNotContain("<strong>Approved</strong>");
                });

                var connections = app.getBean(ConnectionApi.class);
                // Keep a fixture-only copy of an issued credential to check its scope and revocation.
                active = connections.redeem(handoff(api, owner, org, "rotate"));
                connections.verify(active.attempt(), active.token());
                connections.confirm(active.attempt(), active.token());
                assertThat(connections.membership(org, active.token(), member.identity().userId())).isPresent();
                assertUnauthenticated(() -> connections.membership(otherOrg, active.token(), member.identity().userId()));
            }

            setCoverageEnd(upstream, owner.identity().userId(), 31);
            URI disconnect = SOTTO.resolve(API + org + "/connection");
            call(api, disconnect, "DELETE", reviewer.cookie(), null, 403);
            assertLaunch(api, member, org, entry);
            assertThatThrownBy(() -> request(api, SETUP, null)).isInstanceOf(ConnectException.class);
            call(api, disconnect, "DELETE", owner.cookie(), null, 204);
            assertThat(request(api, entry, member.cookie()).statusCode()).isEqualTo(404);
            try (var app = startCloud(pg, keys)) {
                var connections = app.getBean(ConnectionApi.class);
                assertThat(connections.lifecycle(org)).isEqualTo(ConnectionApi.Lifecycle.DISCONNECTED);
                assertUnauthenticated(() -> connections.membership(org, active.token(), member.identity().userId()));
            }
        }
    }

    private static ConfigurableApplicationContext startCloud(PostgreSQLContainer pg, Path keys)
            throws Exception {
        return start(pg, keys, "sotto_access", true, "access.reconciliation.interval=1s");
    }

    private static void enableInBrowser(HttpClient api, HttpClient browser, Owner owner, String org) throws Exception {
        String code = handoff(api, owner, org, "enable");
        String token = csrf(request(browser, SETUP, null).body());
        var completed = postForm(browser, SETUP, "code=" + encode(code) + "&_csrf=" + encode(token));
        assertThat(completed.statusCode()).isEqualTo(303);
        var receipt = request(browser, SETUP.resolve(location(completed)), null);
        assertThat(receipt.statusCode()).isEqualTo(200);
        assertThat(receipt.body()).contains("Sotto confirmed this setup.").doesNotContain(code);
    }

    private static void assertLaunch(HttpClient api, Owner member, String org, URI entry) throws Exception {
        var launched = request(api, entry, member.cookie());
        assertThat(launched.statusCode()).isEqualTo(200);
        assertThat(ProtocolFixture.JSON.readTree(launched.body()).required("launch_url").asString())
                .isEqualTo(SETUP.resolve("/orgs/" + org + "/connection").toString());
    }

    private static void assertUnauthenticated(ThrowingCallable lookup) {
        assertThatThrownBy(lookup).isInstanceOfSatisfying(SottoClient.Failure.class,
                failure -> assertThat(failure.kind()).isEqualTo(SottoClient.Kind.UNAUTHENTICATED));
    }

    private static void setPilotOrganisations(Path fixture, String organisations) throws Exception {
        Path update = Files.writeString(fixture.resolve("next-admission"), organisations);
        Files.move(update, fixture.resolve("cloud-requested"), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    private static void seedCoverage(JdbcTemplate db, String user) {
        db.update("""
                INSERT INTO cloud_coverage_revisions
                    (beneficiary_id, revision, operation_id, evidence_reference, status, fact_count)
                VALUES (?, 1, 'fixture', 'fixture', 'complete', 1)
                """, user);
        db.update("INSERT INTO cloud_coverage_heads (beneficiary_id, current_revision) VALUES (?, 1)", user);
        db.update("""
                INSERT INTO cloud_coverage_revision_facts
                    (beneficiary_id, revision, coverage_id, source_id, starts_at, paid_until)
                VALUES (?, 1, 'fixture', 'fixture', extract(epoch FROM now() - interval '100 days')::bigint,
                        extract(epoch FROM now() + interval '1 day')::bigint)
                """, user);
    }

    private static void setCoverageEnd(JdbcTemplate db, String user, int daysAgo) {
        db.update("""
                UPDATE cloud_coverage_revision_facts
                SET paid_until = extract(epoch FROM now() - (? * interval '1 day'))::bigint
                WHERE beneficiary_id = ?
                """, daysAgo, user);
    }
}
