package uk.co.getsotto.protocolgate;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import com.github.dockerjava.api.model.ExposedPort;
import com.github.dockerjava.api.model.PortBinding;
import com.github.dockerjava.api.model.Ports;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.Testcontainers;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static uk.co.getsotto.protocolgate.BrowserExchange.*;
import static uk.co.getsotto.protocolgate.ConnectedFixture.*;

class PackagedReleaseIT {
    private static final String CADDY = "caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0";

    @ParameterizedTest
    @ValueSource(strings = {"sotto.release.image", "sotto.release.previous"})
    void servesRequestsAcrossFreshInstallAndUpgrade(String initialImage, @TempDir Path temp) throws Exception {
        int issuerPort = FIXTURE.issuer().getPort();
        Testcontainers.exposeHostPorts(issuerPort);
        try (var network = Network.newNetwork(); var pg = postgres().withNetwork(network).withNetworkAliases("postgres").withAccessToHost(true);
                var edge = edge(network); var api = FIXTURE.httpClient()) {
            pg.start();
            // The upstream fixture registers localhost. Keep its signed authority while routing the JVM to the real issuer.
            var forwarded = pg.execInContainer("getent", "ahostsv4", "host.testcontainers.internal");
            assertThat(forwarded.getExitCode()).isZero();
            String forwarder = forwarded.getStdout().trim().split("\\s+")[0];
            var database = pg.execInContainer("getent", "ahostsv4", "postgres");
            assertThat(database.getExitCode()).isZero();
            String db = database.getStdout().trim().split("\\s+")[0];
            String hosts = forwarder + " localhost\n" + db + " postgres\n";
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
                assertSchema(pg, initialImage.equals("sotto.release.previous") ? 8 : 9);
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
                assertSchema(pg, 9);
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

    private static GenericContainer<?> edge(Network network) {
        int port = SETUP.getPort();
        Path keys = Path.of(System.getProperty("sotto.release.edge-keys"));
        String config = "{\n admin off\n auto_https disable_redirects\n}\nhttps://127.0.0.1:" + port + ", https://localhost:" + port
                + " {\n tls /etc/caddy/access.crt /etc/caddy/access.key\n import /etc/caddy/access.caddy\n}\n";
        return new GenericContainer<>(CADDY).withNetwork(network)
                .withCopyToContainer(Transferable.of(config), "/etc/caddy/Caddyfile")
                .withCopyFileToContainer(MountableFile.forHostPath("deploy/access.caddy"), "/etc/caddy/access.caddy")
                .withCopyFileToContainer(MountableFile.forHostPath(keys.resolve("access.crt")), "/etc/caddy/access.crt")
                .withCopyFileToContainer(MountableFile.forHostPath(keys.resolve("access.key")), "/etc/caddy/access.key")
                .withExposedPorts(port).withCreateContainerCmdModifier(cmd -> cmd.getHostConfig().withPortBindings(
                        new PortBinding(Ports.Binding.bindIpAndPort("127.0.0.1", port), new ExposedPort(port))));
    }

    private static GenericContainer<?> image(String property, Network network, String hosts, Path keys) throws Exception {
        var metadata = ProtocolFixture.JSON.readTree(Path.of(System.getProperty("sotto.protocol.connection")).toFile());
        Path deployment = Path.of(metadata.required("deployment_key_path").asString());
        return new GenericContainer<>(System.getProperty(property)).withNetwork(network).withNetworkAliases("access").withAccessToHost(true)
                .withCopyToContainer(Transferable.of(hosts, 0444), "/keys/hosts")
                .withEnv(Map.ofEntries(
                        Map.entry("SPRING_DATASOURCE_URL", "jdbc:postgresql://postgres:5432/sotto_access"),
                        Map.entry("SPRING_DATASOURCE_USERNAME", "sotto_access"), Map.entry("SPRING_DATASOURCE_PASSWORD", "fixture"),
                        Map.entry("ACCESS_SOTTO_ENABLED", "true"), Map.entry("ACCESS_CONNECTIONS_ENABLED", "true"),
                        Map.entry("ACCESS_SOTTO_ISSUER", FIXTURE.issuer().toString()), Map.entry("ACCESS_SOTTO_CALLBACK", FIXTURE.callback().toString()),
                        Map.entry("ACCESS_SOTTO_CLIENTID", FIXTURE.clientId()), Map.entry("ACCESS_SOTTO_PRIVATEKEY", "/keys/deployment.pem"),
                        Map.entry("ACCESS_SOTTO_PUBLICKEY", "/keys/deployment.pub.pem"), Map.entry("ACCESS_CONNECTIONS_KEYFILE", "/keys/credentials"),
                        Map.entry("ACCESS_RECONCILIATION_INTERVAL", "2s"), Map.entry("SERVER_FORWARDHEADERSSTRATEGY", "framework"),
                        Map.entry("JAVA_TOOL_OPTIONS", "-Djdk.net.hosts.file=/keys/hosts -Djavax.net.ssl.trustStore=/keys/trust.p12 -Djavax.net.ssl.trustStorePassword=changeit")))
                .withCopyFileToContainer(MountableFile.forHostPath(deployment, 0444), "/keys/deployment.pem")
                .withCopyFileToContainer(MountableFile.forHostPath(deployment.resolveSibling("deployment.pub.pem"), 0444), "/keys/deployment.pub.pem")
                .withCopyFileToContainer(MountableFile.forHostPath(keys, 0444), "/keys/credentials")
                .withCopyFileToContainer(MountableFile.forHostPath(System.getProperty("sotto.protocol.trust-store"), 0444), "/keys/trust.p12")
                .waitingFor(Wait.forLogMessage(".*Started SottoAccessApplication.*", 1)).withStartupTimeout(Duration.ofMinutes(3));
    }

    private static void assertSchema(PostgreSQLContainer pg, int version) throws Exception {
        var result = pg.execInContainer("psql", "-XAt", "-U", "sotto_access", "-d", "sotto_access", "-c",
                "SELECT max(version::int) FROM access.flyway_schema_history WHERE success AND version IS NOT NULL");
        assertThat(result.getExitCode()).isZero();
        assertThat(result.getStdout().trim()).isEqualTo(Integer.toString(version));
    }

    private static void waitForAccess(HttpClient api) {
        await().atMost(Duration.ofSeconds(30)).until(() -> request(api, SETUP.resolve("/actuator/health"), null).statusCode() == 200);
    }

    private static void connect(HttpClient browser, String code) throws Exception {
        var setup = request(browser, SETUP, null);
        var result = postForm(browser, SETUP, "code=" + encode(code) + "&_csrf=" + encode(csrf(setup.body())));
        assertThat(result.statusCode()).isEqualTo(303);
        assertThat(request(browser, SETUP.resolve(location(result)), null).body()).contains("Sotto confirmed this setup.");
    }
}
