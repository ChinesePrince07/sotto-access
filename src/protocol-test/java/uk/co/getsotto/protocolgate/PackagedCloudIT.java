package uk.co.getsotto.protocolgate;

import java.net.URI;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.Testcontainers;
import org.testcontainers.containers.Network;

import static org.assertj.core.api.Assertions.assertThat;
import static uk.co.getsotto.protocolgate.BrowserExchange.*;
import static uk.co.getsotto.protocolgate.ConnectedFixture.*;
import static uk.co.getsotto.protocolgate.PackagedAccessFixture.*;

class PackagedCloudIT {
    @Test
    void enforcesCloudEligibilityThroughThePackagedService(@TempDir Path temp) throws Exception {
        var issuer = CloudIssuerFixture.load();
        Testcontainers.exposeHostPorts(FIXTURE.issuer().getPort());
        try (var network = Network.newNetwork(); var pg = postgres().withNetwork(network).withNetworkAliases("postgres").withAccessToHost(true);
                var edge = edge(network); var api = FIXTURE.httpClient()) {
            pg.start();
            edge.start();
            Owner owner = login(api, "packaged-cloud-owner");
            Owner member = login(api, "packaged-cloud-member");
            String org = createOrg(api, owner);
            addMember(api, owner, SOTTO.resolve("/orgs/" + org + "/members"), member);
            String environment = createEnvironment(api, owner, org);
            issuer.seedPaid(owner.identity().userId());
            issuer.seedPaid(member.identity().userId());
            issuer.configure(org);
            issuer.awaitCloud(api);

            Path keyring = keyring(temp);
            try (var app = image("sotto.release.image", network, hosts(pg), keyring)
                        .withEnv("ACCESS_CLOUD_POLICY_ENABLED", "true");
                    var ownerWeb = browser(); var memberWeb = browser()) {
                app.start();
                waitForAccess(api);
                connect(ownerWeb, handoff(api, owner, org, "enable"));
                var entry = request(api, SOTTO.resolve(API + org + "/entry"), member.cookie());
                assertThat(entry.statusCode()).isEqualTo(200);
                URI connection = URI.create(ProtocolFixture.JSON.readTree(entry.body()).required("launch_url").asString());
                assertThat(connection).isEqualTo(SETUP.resolve("/orgs/" + org + "/connection"));
                signInAt(memberWeb, member, connection);

                // Model the pilot's existing catalogue while Cloud publication remains disabled.
                var db = new JdbcTemplate(new DriverManagerDataSource(
                        "jdbc:postgresql://" + pg.getHost() + ":" + pg.getMappedPort(5432) + "/sotto_access",
                        "sotto_access", "fixture"));
                db.update("INSERT INTO access.environment_publications (issuer, org_id, env_id, label) VALUES (?, ?, ?, ?)",
                        FIXTURE.issuer().toString(), org, environment, "Private staging");
                URI page = SETUP.resolve("/orgs/" + org + "/environments/" + environment);
                String token = csrf(request(memberWeb, page, null).body());
                var submitted = submit(memberWeb, URI.create(page + "/requests"), token, "private handover");
                assertThat(submitted.statusCode()).isEqualTo(303);
                URI detail = SETUP.resolve(location(submitted));
                assertThat(request(memberWeb, detail, null).body()).contains("private handover", "<dd>Pending</dd>");

                issuer.setCoverageEnd(member.identity().userId(), 1);
                var export = request(memberWeb, detail, null);
                assertThat(export.statusCode()).isEqualTo(200);
                assertThat(export.body()).contains("private handover", "Withdraw request");
                assertThat(submit(memberWeb, URI.create(page + "/requests"), token, "blocked").statusCode()).isEqualTo(403);

                issuer.setCoverageEnd(member.identity().userId(), 31);
                var expired = request(memberWeb, detail, null);
                assertThat(expired.statusCode()).isEqualTo(403);
                assertThat(expired.body()).doesNotContain("private handover", "Private staging");
            }
        }
    }
}
