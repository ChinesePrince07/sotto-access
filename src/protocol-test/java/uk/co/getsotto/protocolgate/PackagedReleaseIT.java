package uk.co.getsotto.protocolgate;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.Testcontainers;
import org.testcontainers.containers.Network;
import org.testcontainers.postgresql.PostgreSQLContainer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static uk.co.getsotto.protocolgate.BrowserExchange.*;
import static uk.co.getsotto.protocolgate.ConnectedFixture.*;
import static uk.co.getsotto.protocolgate.PackagedAccessFixture.*;

class PackagedReleaseIT {
    private static final int BASELINE_SCHEMA = 8;
    private static final int CANDIDATE_SCHEMA = 10;

    @ParameterizedTest
    @ValueSource(strings = {"sotto.release.image", "sotto.release.previous"})
    void servesRequestsAcrossFreshInstallAndUpgrade(String initialImage, @TempDir Path temp) throws Exception {
        int issuerPort = FIXTURE.issuer().getPort();
        Testcontainers.exposeHostPorts(issuerPort);
        try (var network = Network.newNetwork(); var pg = postgres().withNetwork(network).withNetworkAliases("postgres").withAccessToHost(true);
                var edge = edge(network); var api = FIXTURE.httpClient()) {
            pg.start();
            String hosts = hosts(pg);
            edge.start();
            Path keys = keyring(temp);
            Owner owner = login(api, "fixture-alice");
            Owner member = login(api, "fixture-bob");
            Owner reviewer = login(api, "fixture-reviewer");
            Owner outsider = login(api, "fixture-other-owner");
            String org = createOrg(api, owner);
            String otherOrg = createOrg(api, outsider);
            URI members = SOTTO.resolve("/orgs/" + org + "/members");
            addMember(api, owner, members, member);
            call(api, members, "POST", owner.cookie(), "{\"role\":\"admin\",\"user_id\":\"" + reviewer.identity().userId() + "\"}", 201);
            URI catalogue = SETUP.resolve("/orgs/" + org + "/environments");
            String first = createEnvironment(api, owner, org);
            String second = createEnvironment(api, owner, org);
            URI approved, pending, declined;
            try (var app = image(initialImage, network, hosts, keys); var ownerWeb = browser(); var memberWeb = browser(); var reviewerWeb = browser()) {
                app.start();
                waitForAccess(api);
                assertSchema(pg, initialImage.equals("sotto.release.previous") ? BASELINE_SCHEMA : CANDIDATE_SCHEMA);
                connect(ownerWeb, handoff(api, owner, org, "enable"));
                connect(ownerWeb, handoff(api, outsider, otherOrg, "enable"));
                String publisherToken = csrf(signInAt(ownerWeb, owner, catalogue).body());
                for (String env : List.of(first, second)) {
                    assertThat(publish(ownerWeb, catalogue, publisherToken, env, "Payments staging").statusCode()).isEqualTo(303);
                }
                URI page = URI.create(catalogue + "/" + first);
                String token = csrf(signInAt(memberWeb, member, page).body());
                declined = requestAccess(memberWeb, page, token);
                String reviewToken = csrf(signInAt(reviewerWeb, reviewer, declined).body());
                assertThat(action(reviewerWeb, declined, reviewToken, "decline").statusCode()).isEqualTo(303);
                approved = requestAccess(memberWeb, page, token);
                pending = requestAccess(memberWeb, URI.create(catalogue + "/" + second), token);
                assertThat(action(reviewerWeb, approved, reviewToken, "approve").statusCode()).isEqualTo(303);
            }
            try (var app = image("sotto.release.image", network, hosts, keys); var memberWeb = browser(); var otherWeb = browser()) {
                app.start();
                waitForAccess(api);
                assertSchema(pg, CANDIDATE_SCHEMA);
                assertThat(signInAt(memberWeb, member, approved).body()).contains("Approved", "Payments staging", reviewer.identity().userId());
                assertThat(request(memberWeb, declined, null).body()).contains("<dd>Declined</dd>", reviewer.identity().userId());
                assertThat(request(memberWeb, pending, null).body()).contains("<dd>Pending</dd>");
                signInAt(otherWeb, outsider, SETUP.resolve("/orgs/" + otherOrg + "/environments"));
                var privateRequest = request(otherWeb, approved, null);
                assertThat(privateRequest.statusCode()).isEqualTo(404);
                assertThat(privateRequest.body()).doesNotContain("Payments staging");
                for (String env : List.of(first, second)) {
                    call(api, SOTTO.resolve("/environments/" + env + "/grants"), "POST", owner.cookie(),
                            "{\"user_id\":\"" + member.identity().userId() + "\",\"enc_vault_key\":\"AQID\"}", 200);
                }
                await().atMost(Duration.ofSeconds(45)).untilAsserted(() -> {
                    assertThat(request(memberWeb, approved, null).body()).contains("<dd>Fulfilled</dd>", "<strong>Approved</strong>");
                    assertThat(request(memberWeb, pending, null).body()).contains("<dd>Access already granted</dd>")
                            .doesNotContain("<strong>Approved</strong>");
                });
            }
        }
    }

    private static void assertSchema(PostgreSQLContainer pg, int version) throws Exception {
        var result = pg.execInContainer("psql", "-XAt", "-U", "sotto_access", "-d", "sotto_access", "-c",
                "SELECT max(version::int) FROM access.flyway_schema_history WHERE success AND version IS NOT NULL");
        assertThat(result.getExitCode()).isZero();
        assertThat(result.getStdout().trim()).isEqualTo(Integer.toString(version));
    }

}
