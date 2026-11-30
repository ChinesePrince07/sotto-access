package uk.co.getsotto.protocolgate;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import uk.co.getsotto.access.organisations.OrganisationConnections;
import uk.co.getsotto.access.sotto.ConnectionApi;

import static org.assertj.core.api.Assertions.assertThat;
import static uk.co.getsotto.protocolgate.BrowserExchange.*;
import static uk.co.getsotto.protocolgate.ConnectedFixture.*;

class EnvironmentCatalogueIT {
    @Test
    void rechecksPublicationAndSharedLinksAcrossRoleChanges(@TempDir Path directory) throws Exception {
        try (var pg = postgres(); var api = FIXTURE.httpClient(); var aliceWeb = browser(); var bobWeb = browser()) {
            pg.start();
            try (var app = start(pg, keyring(directory))) {
                Owner alice = login(api, "fixture-alice");
                Owner bob = login(api, "fixture-bob");
                String org = createOrg(api, alice);
                String other = createOrg(api, bob);
                var connections = app.getBean(OrganisationConnections.class);
                connections.resume(connections.stage(handoff(api, alice, org, "enable")));
                connections.resume(connections.stage(handoff(api, bob, other, "enable")));
                String env = createEnvironment(api, alice, org);
                String foreign = createEnvironment(api, bob, other);
                URI members = SOTTO.resolve("/orgs/" + org + "/members");
                URI bobMember = SOTTO.resolve(members.getPath() + "/" + bob.identity().userId());
                call(api, members, "POST", alice.cookie(), "{\"role\":\"admin\",\"user_id\":\"" + bob.identity().userId() + "\"}", 201);

                URI catalogue = SETUP.resolve("/orgs/" + org + "/environments");
                URI shared = SETUP.resolve(catalogue.getPath() + "/" + env);
                var admin = signInAt(bobWeb, bob, catalogue);
                String token = csrf(admin.body());
                assertThat(publish(bobWeb, catalogue, token, foreign, "Foreign").statusCode()).isEqualTo(400);
                assertThat(publish(bobWeb, catalogue, "", env, "Missing token").statusCode()).isEqualTo(403);
                var result = publish(bobWeb, catalogue, token, env, "Payments <staging>");
                assertThat(result.statusCode()).isEqualTo(303);
                assertThat(SETUP.resolve(location(result))).isEqualTo(shared);
                var ownerView = signInAt(aliceWeb, alice, shared);
                assertThat(ownerView.body()).contains("<h1>Payments &lt;staging&gt;</h1>").doesNotContain("enc_vault_key", "enc_name");

                call(api, bobMember, "POST", alice.cookie(), "{\"role\":\"member\",\"expected_role\":\"admin\"}", 200);
                assertThat(publish(bobWeb, catalogue, token, env, "New label").statusCode()).isEqualTo(403);
                var memberList = request(bobWeb, catalogue, null);
                assertThat(memberList.body()).contains("Payments &lt;staging&gt;").doesNotContain("Publish environment");
                assertThat(request(bobWeb, shared, null).statusCode()).isEqualTo(200);
                URI foreignLink = SETUP.resolve("/orgs/" + other + "/environments/" + env);
                assertThat(request(bobWeb, foreignLink, null).statusCode()).isEqualTo(404);
                assertThat(request(aliceWeb, foreignLink, null).statusCode()).isEqualTo(403);

                call(api, bobMember, "DELETE", alice.cookie(), null, 200);
                for (URI page : new URI[]{shared, catalogue}) assertHidden(bobWeb, page, 403);

                // Sotto activated a replacement while Access still has the old credential.
                var backend = app.getBean(ConnectionApi.class);
                var staged = backend.redeem(handoff(api, alice, org, "rotate"));
                backend.verify(staged.attempt(), staged.token());
                backend.confirm(staged.attempt(), staged.token());
                for (URI page : new URI[]{shared, catalogue}) assertHidden(aliceWeb, page, 503);
            }
        }
    }

    private static void assertHidden(HttpClient browser, URI page, int status) throws Exception {
        var response = request(browser, page, null);
        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(response.body()).doesNotContain("Payments", "Publish environment", "enc_vault_key");
        assertThat(response.headers().firstValue("Cache-Control")).hasValueSatisfying(value -> assertThat(value).contains("no-store"));
    }

    private static String createEnvironment(HttpClient api, Owner owner, String org) throws Exception {
        String project = UUID.randomUUID().toString();
        String env = UUID.randomUUID().toString();
        call(api, SOTTO.resolve("/projects"), "POST", owner.cookie(),
                "{\"id\":\"" + project + "\",\"org_id\":\"" + org + "\",\"enc_name\":\"AQID\"}", 201);
        call(api, SOTTO.resolve("/projects/" + project + "/environments"), "POST", owner.cookie(),
                "{\"id\":\"" + env + "\",\"enc_name\":\"AQID\",\"enc_vault_key\":\"AQID\"}", 201);
        return env;
    }

    private static HttpClient browser() {
        return FIXTURE.httpClient(new CookieManager(null, (origin, cookie) -> {
            cookie.setVersion(0);
            return CookiePolicy.ACCEPT_ORIGINAL_SERVER.shouldAccept(origin, cookie);
        }));
    }

    private static HttpResponse<String> signInAt(HttpClient browser, Owner owner, URI target) throws Exception {
        var entry = request(browser, target, null);
        var start = request(browser, target.resolve(location(entry)), null);
        var authorised = request(browser, location(start), owner.cookie());
        var callback = request(browser, location(authorised), null);
        assertThat(target.resolve(location(callback))).isEqualTo(target);
        var page = request(browser, target, null);
        assertThat(page.statusCode()).isEqualTo(200);
        return page;
    }

    private static String csrf(String html) {
        var match = CSRF.matcher(html);
        assertThat(match.find()).isTrue();
        return match.group(1);
    }

    private static HttpResponse<String> publish(HttpClient browser, URI catalogue, String csrf, String env, String label)
            throws Exception {
        var form = HttpRequest.BodyPublishers.ofString("environment=" + encode(env) + "&label=" + encode(label) + "&_csrf=" + encode(csrf));
        return browser.send(HttpRequest.newBuilder(catalogue).timeout(Duration.ofSeconds(10))
                .header("Content-Type", "application/x-www-form-urlencoded").POST(form).build(), HttpResponse.BodyHandlers.ofString());
    }
}
