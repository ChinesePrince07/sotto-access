package uk.co.getsotto.protocolgate;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import uk.co.getsotto.access.organisations.OrganisationConnections;
import uk.co.getsotto.access.sotto.ConnectionApi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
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
                String searchQuery = "?q=Payments%20%3Cstaging%3E";
                var ownerView = signInAt(aliceWeb, alice, URI.create(shared + searchQuery));
                assertThat(ownerView.body()).contains("<h1>Payments &lt;staging&gt;</h1>",
                        "href=\"" + catalogue.getPath() + searchQuery + "\">Requestable environments</a>")
                        .doesNotContain("enc_vault_key", "enc_name");

                call(api, bobMember, "POST", alice.cookie(), "{\"role\":\"member\",\"expected_role\":\"admin\"}", 200);
                assertThat(publish(bobWeb, catalogue, token, env, "New label").statusCode()).isEqualTo(403);
                var memberList = request(bobWeb, catalogue, null);
                assertThat(memberList.body()).contains("Payments &lt;staging&gt;").doesNotContain("Publish environment");
                try (var signedOut = browser()) {
                    URI savedSearch = URI.create(catalogue + "?page=2&q=Payments%20%3Cstaging%3E");
                    var search = signInAt(signedOut, bob, savedSearch);
                    assertThat(search.body()).contains("value=\"Payments &lt;staging&gt;\"", "<span>Page 2</span>",
                            "No environments match your search on this page.");
                }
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

    @Test
    void rechecksReadinessAndPrivateHistoryWithTheRealIssuer(@TempDir Path directory) throws Exception {
        try (var pg = postgres(); var api = FIXTURE.httpClient(); var aliceWeb = browser(); var bobWeb = browser()) {
            pg.start();
            try (var app = start(pg, keyring(directory))) {
                Owner alice = login(api, "fixture-alice");
                Owner bob = login(api, "fixture-bob");
                String org = createOrg(api, alice);
                createOrg(api, bob); // Bob also owns a different organisation throughout this flow.
                var connections = app.getBean(OrganisationConnections.class);
                connections.resume(connections.stage(handoff(api, alice, org, "enable")));
                URI members = SOTTO.resolve("/orgs/" + org + "/members");
                URI role = SOTTO.resolve(members.getPath() + "/" + bob.identity().userId());
                call(api, members, "POST", alice.cookie(), "{\"role\":\"admin\",\"user_id\":\"" + bob.identity().userId() + "\"}", 201);
                String env = createEnvironment(api, bob, org);
                URI catalogue = SETUP.resolve("/orgs/" + org + "/environments");
                URI shared = SETUP.resolve(catalogue.getPath() + "/" + env);
                URI submit = SETUP.resolve(shared.getPath() + "/requests");
                var admin = signInAt(bobWeb, bob, catalogue);
                assertThat(publish(bobWeb, catalogue, csrf(admin.body()), env, "Private staging").statusCode()).isEqualTo(303);
                assertThat(request(bobWeb, shared, null).body()).contains("Open in Sotto",
                        SOTTO.resolve("/app/orgs/" + org + "/environments/" + env).toString()).doesNotContain("<textarea");
                var form = signInAt(aliceWeb, alice, shared);
                String token = csrf(form.body());
                assertThat(form.body()).contains("Request access for myself", "action=\"" + submit.getPath() + "\"");
                call(api, role, "POST", alice.cookie(), "{\"role\":\"member\",\"expected_role\":\"admin\"}", 200);
                var blocked = submit(aliceWeb, submit, token, "discarded");
                assertThat(blocked.statusCode()).isEqualTo(409);
                assertThat(blocked.body()).contains(SOTTO.resolve("/app/orgs/" + org + "/members").toString())
                        .doesNotContain("<textarea", "discarded");
                assertThat(request(aliceWeb, shared, null).body()).contains("Another admin or owner").doesNotContain("<textarea");
                call(api, role, "POST", alice.cookie(), "{\"role\":\"admin\",\"expected_role\":\"member\"}", 200);
                assertThat(submit(aliceWeb, submit, "", "missing token").statusCode()).isEqualTo(403);
                assertThat(submit(aliceWeb, submit, token, "x".repeat(501)).statusCode()).isEqualTo(400);
                var sent = submit(aliceWeb, submit, token, "<b>handover</b>");
                assertThat(sent.statusCode()).isEqualTo(303);
                URI detail = SETUP.resolve(location(sent));
                assertThat(detail.getPath()).matches("/requests/[0-9a-f-]{36}");
                assertThat(location(submit(aliceWeb, submit, token, "replacement"))).isEqualTo(location(sent));
                // The form also supplies a different requester id. Only the session identifies the requester.
                var own = request(aliceWeb, detail, null);
                assertThat(own.statusCode()).isEqualTo(200);
                assertThat(own.body()).contains("Pending", "Copy request link", "&lt;b&gt;handover&lt;/b&gt;", alice.identity().userId())
                        .doesNotContain("<b>handover</b>", "replacement", "someone-else");
                assertThat(own.headers().firstValue("Cache-Control")).hasValueSatisfying(v -> assertThat(v).contains("no-store"));
                assertThat(request(aliceWeb, shared, null).body()).contains(detail.getPath()).doesNotContain("<textarea");
                URI queue = SETUP.resolve("/orgs/" + org + "/reviews");
                try (var fresh = browser()) {
                    var secondPage = signInAt(fresh, bob, URI.create(queue + "?page=2"));
                    assertThat(secondPage.body()).contains("Previous page").doesNotContain(detail.getPath());
                    var queued = request(fresh, queue, null);
                    assertThat(queued.body()).contains(detail.getPath(), "Private staging", alice.identity().userId());
                }
                var review = request(bobWeb, detail, null);
                assertThat(review.body()).contains("&lt;b&gt;handover&lt;/b&gt;", "Approve request", "Decline request")
                        .doesNotContain("Withdraw request");
                String reviewToken = csrf(review.body());
                assertThat(own.body()).contains("Withdraw request").doesNotContain("Approve request");
                assertThat(action(aliceWeb, detail, token, "approve").statusCode()).isEqualTo(403);
                assertThat(action(bobWeb, detail, reviewToken, "withdraw").statusCode()).isEqualTo(403);
                call(api, role, "POST", alice.cookie(), "{\"role\":\"member\",\"expected_role\":\"admin\"}", 200);
                assertPrivate(bobWeb, detail);
                assertThat(action(bobWeb, detail, reviewToken, "approve").statusCode()).isEqualTo(404);
                assertThat(request(bobWeb, queue, null).statusCode()).isEqualTo(403);
                assertThat(request(aliceWeb, shared, null).body()).contains(detail.getPath(), "Another admin or owner");
                assertThat(request(aliceWeb, detail, null).body()).contains("Your request is still pending", "Manage members in Sotto");
                call(api, role, "DELETE", alice.cookie(), null, 200);
                assertPrivate(bobWeb, detail);
                assertThat(action(bobWeb, detail, reviewToken, "decline").statusCode()).isEqualTo(404);
                reviewWithNewAdmin(api, alice, members, detail, shared, aliceWeb, token);
            }
        }
    }

    @Test
    void previewsAndConfirmsUnpublicationForTheCurrentOrganisation(@TempDir Path directory) throws Exception {
        try (var pg = postgres(); var api = FIXTURE.httpClient(); var ownerWeb = browser(); var adminWeb = browser(); var memberWeb = browser()) {
            pg.start();
            try (var app = start(pg, keyring(directory))) {
                Owner owner = login(api, "fixture-alice");
                Owner admin = login(api, "fixture-bob");
                Owner member = login(api, "fixture-teammate");
                String org = createOrg(api, owner);
                String otherOrg = createOrg(api, admin);
                var connections = app.getBean(OrganisationConnections.class);
                connections.resume(connections.stage(handoff(api, owner, org, "enable")));
                connections.resume(connections.stage(handoff(api, admin, otherOrg, "enable")));
                URI members = SOTTO.resolve("/orgs/" + org + "/members");
                call(api, members, "POST", owner.cookie(), "{\"role\":\"admin\",\"user_id\":\"" + admin.identity().userId() + "\"}", 201);
                call(api, members, "POST", owner.cookie(), "{\"role\":\"member\",\"user_id\":\"" + member.identity().userId() + "\"}", 201);
                String env = createEnvironment(api, owner, org);
                URI catalogue = SETUP.resolve("/orgs/" + org + "/environments");
                URI shared = SETUP.resolve(catalogue.getPath() + "/" + env);
                URI submit = SETUP.resolve(shared.getPath() + "/requests");
                URI editLabel = SETUP.resolve(shared.getPath() + "/edit-label");
                URI unpublish = SETUP.resolve(shared.getPath() + "/unpublish");
                URI grant = SOTTO.resolve("/environments/" + env + "/grant");
                String originalGrant = call(api, grant, "GET", owner.cookie(), null, 200).body();
                String ownerToken = csrf(signInAt(ownerWeb, owner, catalogue).body());
                assertThat(publish(ownerWeb, catalogue, ownerToken, env, "Staging").statusCode()).isEqualTo(303);
                assertThat(request(ownerWeb, catalogue, null).body()).contains(unpublish.getPath(), editLabel.getPath());
                String adminToken = csrf(signInAt(adminWeb, admin, shared).body());
                URI approved = SETUP.resolve(location(submit(adminWeb, submit, adminToken, "release")));
                assertThat(action(ownerWeb, approved, ownerToken, "approve").statusCode()).isEqualTo(303);
                String memberToken = csrf(signInAt(memberWeb, member, shared).body());
                URI pending = SETUP.resolve(location(submit(memberWeb, submit, memberToken, "")));

                var editor = request(ownerWeb, editLabel, null);
                assertThat(editor.statusCode()).isEqualTo(200);
                assertThat(editor.body()).contains("value=\"Staging\"");
                var fields = "version=" + version(editor.body()) + "&label=" + encode("Staging intake");
                assertThat(postForm(ownerWeb, editLabel, fields).statusCode()).isEqualTo(403);
                var saved = postForm(ownerWeb, editLabel, fields + "&_csrf=" + encode(ownerToken));
                assertThat(saved.statusCode()).isEqualTo(303);
                assertThat(SETUP.resolve(location(saved))).isEqualTo(shared);
                assertThat(request(memberWeb, shared, null).body()).contains("<h1>Staging intake</h1>");
                assertThat(request(adminWeb, approved, null).body()).contains("<h1>Staging</h1>", "<dd>Approved</dd>");
                assertThat(request(memberWeb, pending, null).body()).contains("<h1>Staging</h1>", "<dd>Pending</dd>");

                var preview = request(adminWeb, unpublish, null);
                assertThat(preview.body()).contains("Unpublish Staging intake?", "<dt>Pending requests</dt><dd>1</dd>",
                        "<dt>Approved requests</dt><dd>1</dd>");
                String version = version(preview.body());
                assertThat(confirm(ownerWeb, unpublish, "", version).statusCode()).isEqualTo(403);
                assertThat(request(memberWeb, catalogue, null).body()).doesNotContain(unpublish.getPath(), editLabel.getPath());
                call(api, SOTTO.resolve(members.getPath() + "/" + admin.identity().userId()), "POST", owner.cookie(),
                        "{\"role\":\"member\",\"expected_role\":\"admin\"}", 200);
                var denied = request(adminWeb, unpublish, null);
                assertThat(denied.statusCode()).isEqualTo(403);
                assertThat(denied.body()).doesNotContain("Staging", "Pending requests", "Approved requests");
                assertThat(confirm(adminWeb, unpublish, adminToken, version).statusCode()).isEqualTo(403);
                URI foreign = SETUP.resolve("/orgs/" + otherOrg + "/environments/" + env + "/unpublish");
                assertThat(request(adminWeb, foreign, null).statusCode()).isEqualTo(404);
                assertThat(confirm(adminWeb, foreign, adminToken, version).statusCode()).isEqualTo(404);

                var confirmed = confirm(ownerWeb, unpublish, ownerToken, version);
                assertThat(confirmed.statusCode()).isEqualTo(303);
                assertThat(SETUP.resolve(location(confirmed))).isEqualTo(catalogue);
                assertThat(request(ownerWeb, catalogue, null).body()).contains("Environment unpublished.").doesNotContain(shared.getPath());
                assertThat(request(memberWeb, shared, null).statusCode()).isEqualTo(404);
                assertThat(submit(memberWeb, submit, memberToken, "late").statusCode()).isEqualTo(404);
                assertThat(request(adminWeb, approved, null).body()).contains("<dd>Closed</dd>", "<strong>Approved</strong>",
                        "This environment is no longer accepting requests.");
                assertThat(request(memberWeb, pending, null).body()).contains("<dd>Closed</dd>", "This environment is no longer accepting requests.");
                assertThat(call(api, grant, "GET", owner.cookie(), null, 200).body()).isEqualTo(originalGrant);

                assertThat(publish(ownerWeb, catalogue, ownerToken, env, "Staging again").statusCode()).isEqualTo(303);
                assertThat(confirm(ownerWeb, unpublish, ownerToken, version).statusCode()).isEqualTo(404);
                assertThat(request(memberWeb, shared, null).body()).contains("Staging again", "Request access for myself");
                assertThat(request(adminWeb, approved, null).body()).contains("<h1>Staging</h1>", "<dd>Closed</dd>");
            }
        }
    }

    @Test
    void reconcilesDirectGrantsAndDeparturesAfterAnOfflineDisconnect(@TempDir Path directory) throws Exception {
        try (var pg = postgres(); var api = FIXTURE.httpClient()) {
            pg.start();
            Path keys = keyring(directory);
            Owner owner = login(api, "fixture-alice");
            Owner member = login(api, "fixture-bob");
            Owner departing = login(api, "fixture-teammate");
            String org = createOrg(api, owner);
            URI members = SOTTO.resolve("/orgs/" + org + "/members");
            for (Owner person : List.of(member, departing)) addMember(api, owner, members, person);
            String first = createEnvironment(api, owner, org);
            String second = createEnvironment(api, owner, org);
            URI catalogue = SETUP.resolve("/orgs/" + org + "/environments");
            URI firstPage = SETUP.resolve(catalogue.getPath() + "/" + first);
            URI secondPage = SETUP.resolve(catalogue.getPath() + "/" + second);
            URI pending, approved, declined, leftPending, leftApproved;
            String declineNote = "Please use the other staging environment.";
            try (var app = start(pg, keys); var ownerWeb = browser(); var memberWeb = browser(); var departingWeb = browser()) {
                var service = app.getBean(OrganisationConnections.class);
                service.resume(service.stage(handoff(api, owner, org, "enable")));
                String ownerToken = csrf(signInAt(ownerWeb, owner, catalogue).body());
                for (String env : List.of(first, second)) {
                    assertThat(publish(ownerWeb, catalogue, ownerToken, env, "Staging").statusCode()).isEqualTo(303);
                }
                String memberToken = csrf(signInAt(memberWeb, member, firstPage).body());
                String departingToken = csrf(signInAt(departingWeb, departing, firstPage).body());
                declined = requestAccess(memberWeb, firstPage, memberToken);
                var review = request(ownerWeb, declined, null);
                var declineForm = Pattern.compile("<form[^>]*>.*?</form>", Pattern.DOTALL).matcher(review.body()).results()
                        .map(MatchResult::group).filter(form -> form.contains("name=\"declineNote\""))
                        .findFirst().orElseThrow(() -> new AssertionError("Missing decline form"));
                var recorded = postForm(ownerWeb, declined.resolve(declined.getPath() + "/actions"),
                        "action=decline&declineNote=" + encode(declineNote) + "&_csrf=" + encode(csrf(declineForm)));
                assertThat(recorded.statusCode()).isEqualTo(303);
                pending = requestAccess(memberWeb, firstPage, memberToken);
                approved = requestAccess(memberWeb, secondPage, memberToken);
                leftPending = requestAccess(departingWeb, firstPage, departingToken);
                leftApproved = requestAccess(departingWeb, secondPage, departingToken);
                for (URI detail : List.of(approved, leftApproved)) {
                    assertThat(action(ownerWeb, detail, ownerToken, "approve").statusCode()).isEqualTo(303);
                }
            }

            call(api, SOTTO.resolve(API + org + "/connection"), "DELETE", owner.cookie(), null, 204);
            for (String env : List.of(first, second)) {
                call(api, SOTTO.resolve("/environments/" + env + "/grants"), "POST", owner.cookie(),
                        "{\"user_id\":\"" + member.identity().userId() + "\",\"enc_vault_key\":\"AQID\"}", 200);
            }
            call(api, SOTTO.resolve(members.getPath() + "/" + departing.identity().userId()), "DELETE", owner.cookie(), null, 200);

            try (var app = start(pg, keys)) {
                var db = app.getBean(JdbcTemplate.class);
                await().atMost(Duration.ofSeconds(100)).until(() -> db.queryForObject(
                        "SELECT active_attempt IS NULL FROM organisation_connections WHERE org_id = ?", Boolean.class, org));
                assertThat(db.queryForList("SELECT state FROM access_requests WHERE org_id = ?", String.class, org))
                        .containsExactlyInAnyOrder("Pending", "Pending", "Approved", "Approved", "Declined");
                var service = app.getBean(OrganisationConnections.class);
                service.resume(service.stage(handoff(api, owner, org, "enable")));
                long started = System.nanoTime();
                // Only the scheduler can produce these observations. No Access client is open.
                await().atMost(Duration.ofSeconds(100)).until(() -> db.queryForObject(
                        "SELECT count(*) FROM request_history WHERE actor_id IS NULL", Integer.class) == 4);
                System.out.printf("Confirmed four open requests after reconnect in %d ms%n",
                        Duration.ofNanos(System.nanoTime() - started).toMillis());
                try (var ownerWeb = browser(); var memberWeb = browser(); var rejoined = browser()) {
                    var direct = signInAt(memberWeb, member, pending);
                    assertThat(direct.body()).contains("<dd>Access already granted</dd>", "Confirmed by Sotto", "Open in Sotto")
                            .doesNotContain("<strong>Approved</strong>");
                    assertThat(request(memberWeb, approved, null).body()).contains("<dd>Fulfilled</dd>", "<strong>Approved</strong>");
                    assertThat(request(memberWeb, declined, null).body()).contains("<dd>Declined</dd>", declineNote)
                            .doesNotContain("Confirmed by Sotto");
                    assertThat(signInAt(ownerWeb, owner, leftApproved).body())
                            .contains("<dd>Closed</dd>", "<strong>Approved</strong>", "Requester is no longer a member.");
                    assertThat(request(ownerWeb, leftPending, null).body()).contains("<dd>Closed</dd>", "Requester is no longer a member.");
                    addMember(api, owner, members, departing);
                    String token = csrf(signInAt(rejoined, departing, firstPage).body());
                    assertThat(requestAccess(rejoined, firstPage, token)).isNotEqualTo(leftPending);
                }
            }
        }
    }

    private static HttpResponse<String> confirm(HttpClient browser, URI uri, String csrf, String version) throws Exception {
        return postForm(browser, uri, "version=" + encode(version) + "&_csrf=" + encode(csrf));
    }

    private static String version(String html) {
        var field = java.util.regex.Pattern.compile("name=\"version\" value=\"([0-9]+)\"").matcher(html);
        assertThat(field.find()).isTrue();
        return field.group(1);
    }

    private static void reviewWithNewAdmin(HttpClient api, Owner owner, URI members, URI detail, URI shared,
            HttpClient requester, String requesterToken) throws Exception {
        // Only the environment creator received a grant. This newly appointed reviewer has no environment key.
        Owner reviewer = login(api, "fixture-reviewer");
        call(api, members, "POST", owner.cookie(), "{\"role\":\"admin\",\"user_id\":\"" + reviewer.identity().userId() + "\"}", 201);
        try (var reviewerWeb = browser()) {
            var page = signInAt(reviewerWeb, reviewer, detail);
            String token = csrf(page.body());
            assertThat(action(reviewerWeb, detail, "", "approve").statusCode()).isEqualTo(403);
            var approved = action(reviewerWeb, detail, token, "approve");
            assertThat(approved.statusCode()).isEqualTo(303);
            assertThat(SETUP.resolve(location(approved))).isEqualTo(detail);
            assertThat(action(reviewerWeb, detail, token, "decline").statusCode()).isEqualTo(303);
            var handoff = request(reviewerWeb, detail, null);
            assertThat(handoff.body()).contains("Awaiting grant in Sotto", reviewer.identity().userId(),
                    SOTTO.resolve("/app" + shared.getPath()).toString()).doesNotContain("Approve request", "Declined");
            assertThat(action(requester, detail, requesterToken, "withdraw").statusCode()).isEqualTo(303);
            var withdrawn = request(requester, detail, null);
            assertThat(withdrawn.body()).contains("<dd>Withdrawn</dd>", "<strong>Approved</strong>", "<strong>Withdrawn</strong>",
                    "href=\"" + shared.getPath() + "\">Open published environment</a>")
                    .doesNotContain("Awaiting grant in Sotto", "Withdraw request");
            assertThat(request(requester, shared, null).body()).contains("Request access for myself");
            assertThat(request(reviewerWeb, detail, null).body()).doesNotContain("Open published environment");
            var next = submit(requester, SETUP.resolve(shared.getPath() + "/requests"), requesterToken, "");
            assertThat(next.statusCode()).isEqualTo(303);
            URI second = SETUP.resolve(location(next));
            assertThat(second).isNotEqualTo(detail);
            assertThat(action(reviewerWeb, second, token, "decline").statusCode()).isEqualTo(303);
            assertThat(request(requester, second, null).body()).contains("<dd>Declined</dd>").doesNotContain("Withdraw request");
        }
    }

    private static void assertPrivate(HttpClient browser, URI detail) throws Exception {
        var response = request(browser, detail, null);
        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.body()).doesNotContain("Private staging", "handover", "Pending");
    }

    private static void assertHidden(HttpClient browser, URI page, int status) throws Exception {
        var response = request(browser, page, null);
        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(response.body()).doesNotContain("Payments", "Publish environment", "enc_vault_key");
        assertThat(response.headers().firstValue("Cache-Control")).hasValueSatisfying(value -> assertThat(value).contains("no-store"));
    }
}
