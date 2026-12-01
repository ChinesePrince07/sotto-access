package uk.co.getsotto.protocolgate;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import uk.co.getsotto.access.organisations.OrganisationConnections;
import uk.co.getsotto.access.sotto.ConnectionApi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static uk.co.getsotto.protocolgate.BrowserExchange.*;
import static uk.co.getsotto.protocolgate.ConnectedFixture.*;

class CloudEligibilityIT {
    @Test
    void appliesLiveCloudDecisionsWithoutRequiringAnotherSignIn(@TempDir Path temp) throws Exception {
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
            String otherOrg = createOrg(api, outsider);
            URI members = SOTTO.resolve("/orgs/" + org + "/members");
            addMember(api, owner, members, member);
            call(api, members, "POST", owner.cookie(),
                    "{\"role\":\"admin\",\"user_id\":\"" + reviewer.identity().userId() + "\"}", 201);
            String first = createEnvironment(api, owner, org);
            String second = createEnvironment(api, owner, org);
            URI catalogue = SETUP.resolve("/orgs/" + org + "/environments");
            URI environment = URI.create(catalogue + "/" + first);
            URI pendingEnvironment = URI.create(catalogue + "/" + second);
            URI queue = SETUP.resolve("/orgs/" + org + "/reviews");

            var keys = keyring(temp);
            try (var app = start(pg, keys); var ownerWeb = browser()) {
                var connections = app.getBean(OrganisationConnections.class);
                connections.resume(connections.stage(handoff(api, owner, org, "enable")));
                connections.resume(connections.stage(handoff(api, outsider, otherOrg, "enable")));
                String token = csrf(signInAt(ownerWeb, owner, catalogue).body());
                assertThat(publish(ownerWeb, catalogue, token, first, "Payments").statusCode()).isEqualTo(303);
                assertThat(publish(ownerWeb, catalogue, token, second, "Reporting").statusCode()).isEqualTo(303);
            }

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
            var launched = request(api, entry, member.cookie());
            assertThat(launched.statusCode()).isEqualTo(200);
            assertThat(ProtocolFixture.JSON.readTree(launched.body()).required("launch_url").asString())
                    .isEqualTo(SETUP.resolve("/orgs/" + org + "/connection").toString());

            try (var app = start(pg, keys, "sotto_access", true);
                    var memberWeb = browser(); var reviewerWeb = browser(); var outsiderWeb = browser()) {
                String memberToken = csrf(signInAt(memberWeb, member, environment).body());
                var submitted = submit(memberWeb, URI.create(environment + "/requests"), memberToken, "private handover");
                assertThat(submitted.statusCode()).isEqualTo(303);
                URI approved = SETUP.resolve(location(submitted));
                URI pending = requestAccess(memberWeb, pendingEnvironment, memberToken);
                String reviewerToken = csrf(signInAt(reviewerWeb, reviewer, approved).body());
                assertThat(action(reviewerWeb, approved, reviewerToken, "approve").statusCode()).isEqualTo(303);

                signInAt(outsiderWeb, outsider, SETUP.resolve("/orgs/" + otherOrg + "/environments"));
                var foreign = request(outsiderWeb, approved, null);
                assertThat(foreign.statusCode()).isEqualTo(404);
                assertThat(foreign.body()).doesNotContain("private handover", "Payments");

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
                call(api, SOTTO.resolve(API + org + "/connection"), "DELETE", owner.cookie(), null, 204);
                assertThat(lifecycle.lifecycle(org)).isEqualTo(ConnectionApi.Lifecycle.DISCONNECTED);
            }
        }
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
