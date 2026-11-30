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

import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;
import uk.co.getsotto.access.SottoAccessApplication;
import uk.co.getsotto.access.identity.SottoIdentity;

import static org.assertj.core.api.Assertions.*;
import static uk.co.getsotto.protocolgate.BrowserExchange.*;

final class ConnectedFixture {
    static final ProtocolFixture FIXTURE = ProtocolFixture.load();
    static final URI SOTTO = FIXTURE.issuer().resolve("/");
    static final URI SETUP = FIXTURE.callback().resolve("/access/setup");
    static final String API = "/integrations/access/v1/orgs/";
    static final Pattern CSRF = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"");

    static Path keyring(Path directory) throws Exception {
        var generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        Path keys = directory.resolve("keys");
        Files.writeString(keys, "current=test\ntest=" + Base64.getEncoder().encodeToString(generator.generateKey().getEncoded()));
        return keys;
    }

    static PostgreSQLContainer postgres() {
        return new PostgreSQLContainer("postgres@sha256:07abc3f43c9395b0bdbbab36bc25ddb0e8d83cd4fcafb5fb7d6abe14ff156dd8")
                .withDatabaseName("postgres").withUsername("postgres").withEnv("ACCESS_DB_PASSWORD", "fixture")
                .withCopyFileToContainer(MountableFile.forHostPath("scripts/provision-access.sql"), "/docker-entrypoint-initdb.d/access.sql");
    }

    static ConfigurableApplicationContext start(PostgreSQLContainer pg, Path keys) throws Exception {
        return start(pg, keys, "sotto_access");
    }

    static ConfigurableApplicationContext start(PostgreSQLContainer pg, Path keys, String database) throws Exception {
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
                "--spring.datasource.url=jdbc:postgresql://" + pg.getHost() + ":" + pg.getMappedPort(5432) + "/" + database,
                "--spring.datasource.username=sotto_access", "--spring.datasource.password=fixture");
    }

    record Owner(String cookie, SottoIdentity identity) {
        @Override public String toString() { return "Fixture owner"; }
    }

    static Owner login(HttpClient browser, String who) throws Exception {
        var login = request(browser, SOTTO.resolve("/auth/github/login?redirect_uri=" + encode(SOTTO.toString())
                + "&state=organisation-setup"), null);
        String state = query(location(login)).get("state");
        var callback = request(browser, SOTTO.resolve("/auth/github/callback?state=" + encode(state) + "&code=" + who), null);
        String session = cookie(callback, "sotto_session");
        var me = request(browser, SOTTO.resolve("/auth/me"), session);
        return new Owner(session, new SottoIdentity(FIXTURE.issuer().toString(),
                ProtocolFixture.JSON.readTree(me.body()).required("user_id").asString()));
    }

    static String createOrg(HttpClient browser, Owner owner) throws Exception {
        String org = UUID.randomUUID().toString();
        call(browser, SOTTO.resolve("/orgs"), "POST", owner.cookie(),
                "{\"id\":\"" + org + "\",\"enc_name\":\"AQID\",\"enc_org_key\":\"AQID\"}", 201);
        return org;
    }

    static String handoff(HttpClient browser, Owner owner, String org, String action) throws Exception {
        var result = call(browser, SOTTO.resolve(API + org + "/connection/" + action), "POST", owner.cookie(), null, 200);
        URI url = URI.create(ProtocolFixture.JSON.readTree(result.body()).required("handoff_url").asString());
        assertThat(url.resolve("/access/setup")).isEqualTo(SETUP);
        assertThat(url.getPath()).isEqualTo(SETUP.getPath());
        return url.getFragment().split("=", 2)[1];
    }

    static HttpResponse<String> call(HttpClient browser, URI uri, String method, String cookie, String body,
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
