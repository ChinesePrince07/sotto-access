package uk.co.getsotto.protocolgate;

import java.net.CookieManager;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.oauth2.jwt.JwtException;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.junit.jupiter.api.AfterAll;
import uk.co.getsotto.access.SottoAccessApplication;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static uk.co.getsotto.protocolgate.BrowserExchange.*;

@ExtendWith(OutputCaptureExtension.class)
@SpringBootTest(classes = SottoAccessApplication.class, webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT,
        properties = "access.sotto.enabled=true")
class ApplicationSignInIT {
    private static final ProtocolFixture FIXTURE = ProtocolFixture.load();
    private static final URI ACCESS = FIXTURE.callback().resolve("/");
    private static final String COOKIE = "SOTTO_ACCESS_SESSION";
    private static final String RETURN = "/requests/8809a562-dd90-4691-a888-e6c2475aa997";

    private static final PostgreSQLContainer POSTGRES = ConnectedFixture.postgres();

    @AfterAll
    static void stopDatabase() { POSTGRES.stop(); }

    @DynamicPropertySource
    static void registration(DynamicPropertyRegistry properties) throws Exception {
        POSTGRES.start();
        properties.add("spring.datasource.url", () -> "jdbc:postgresql://" + POSTGRES.getHost() + ":" + POSTGRES.getMappedPort(5432) + "/sotto_access");
        properties.add("spring.datasource.username", () -> "sotto_access");
        properties.add("spring.datasource.password", () -> "fixture");
        var settings = ProtocolFixture.JSON.readTree(Path.of(System.getProperty("sotto.protocol.connection")).toFile());
        Path key = Path.of(settings.required("deployment_key_path").asString());
        properties.add("access.sotto.issuer", () -> FIXTURE.issuer().toString());
        properties.add("access.sotto.client-id", FIXTURE::clientId);
        properties.add("access.sotto.callback", () -> FIXTURE.callback().toString());
        properties.add("access.sotto.private-key", key::toString);
        properties.add("access.sotto.public-key", () -> key.resolveSibling("deployment.pub.pem").toString());
        properties.add("server.ssl.key-store", () -> Path.of(System.getProperty("sotto.protocol.callback-store")).toUri().toString());
        properties.add("server.ssl.key-store-password", () -> "changeit");
        properties.add("server.address", FIXTURE.callback()::getHost);
        properties.add("server.port", FIXTURE.callback()::getPort);
    }

    @Test
    void signsInThroughCaddyAndReturnsOnlyToTheRequestedLocalPath(CapturedOutput output) throws Exception {
        // Sotto uses ordinary browser cookie syntax. JDK CookieManager otherwise writes
        // Max-Age cookies using the older versioned (quoted) Cookie header.
        var cookies = new CookieManager(null, (origin, cookie) -> {
            cookie.setVersion(0);
            return java.net.CookiePolicy.ACCEPT_ORIGINAL_SERVER.shouldAccept(origin, cookie);
        });
        try (var browser = FIXTURE.httpClient(cookies); var isolated = FIXTURE.httpClient()) {
            String sottoCookie = loginToSotto(browser);
            var account = request(browser, FIXTURE.issuer().resolve("/auth/me"), null);
            assertThat(account.statusCode()).isEqualTo(200);
            String subject = ProtocolFixture.JSON.readTree(account.body()).required("user_id").asString();
            var attempt = begin(browser);
            var authorised = request(browser, attempt.authorisation(), null);
            assertThat(authorised.statusCode()).isEqualTo(303);
            URI callback = location(authorised);
            assertThat(request(isolated, callback, null).statusCode()).isEqualTo(401);
            var success = request(browser, callback, null);
            assertThat(success.statusCode()).isEqualTo(302);
            assertThat(ACCESS.resolve(location(success))).isEqualTo(ACCESS.resolve(RETURN));
            assertThat(success.headers().firstValue("Referrer-Policy")).contains("no-referrer");
            String session = accessCookie(success);
            assertThat(session.equals(attempt.cookie())).isFalse();
            assertThat(request(browser, ACCESS, null).body()).contains(subject, FIXTURE.issuer().toString(), "Sign out");
            assertThat(request(isolated, ACCESS, sottoCookie).body()).doesNotContain("Sign out");
            assertThat(request(browser, ACCESS.resolve("/orgs/private"), null).statusCode()).isEqualTo(403);
            for (String sensitive : List.of(query(callback).get("code"), query(callback).get("state"),
                    session, sottoCookie, "client_assertion=")) {
                assertThat(output.getAll().contains(sensitive)).as("authentication material logged").isFalse();
            }
        }
    }

    @Test
    void twoTabsCanCompleteTheirOwnSignInInReverseOrder() throws Exception {
        try (var browser = FIXTURE.httpClient()) {
            String sottoCookie = loginToSotto(browser);
            var first = begin(browser);
            var second = request(browser, ACCESS.resolve("/oauth2/authorization/sotto"), first.cookie());
            URI firstCallback = location(request(browser, first.authorisation(), sottoCookie));
            URI secondCallback = location(request(browser, location(second), sottoCookie));
            var secondLogin = request(browser, secondCallback, first.cookie());
            assertThat(secondLogin.statusCode()).isEqualTo(302);
            assertThat(ACCESS.resolve(location(secondLogin))).isEqualTo(ACCESS);
            var firstLogin = request(browser, firstCallback, cookie(secondLogin, COOKIE));
            assertThat(firstLogin.statusCode()).isEqualTo(302);
            assertThat(ACCESS.resolve(location(firstLogin))).isEqualTo(ACCESS.resolve(RETURN));
        }
    }

    @Test
    void rejectsUncorrelatedCallbacksAndAlteredNonces() throws Exception {
        try (var browser = FIXTURE.httpClient()) {
            String sottoCookie = loginToSotto(browser);
            for (String mismatch : new String[]{"nonce", "state", "issuer", "host"}) {
                var attempt = begin(browser);
                URI authorisation = attempt.authorisation();
                if (mismatch.equals("nonce")) {
                    authorisation = URI.create(authorisation.toString().replaceFirst("nonce=[^&]+", "nonce=other"));
                }
                URI callback = location(request(browser, authorisation, sottoCookie));
                callback = switch (mismatch) {
                    case "state" -> URI.create(callback.toString().replaceFirst("state=[^&]+", "state=other"));
                    case "issuer" -> URI.create(callback + "&iss=https%3A%2F%2Fother.invalid");
                    case "host" -> URI.create(callback.toString().replace("127.0.0.1", "localhost"));
                    default -> callback;
                };
                assertThat(request(browser, callback, attempt.cookie()).statusCode()).as(mismatch).isEqualTo(401);
                assertThat(request(browser, ACCESS, attempt.cookie()).body()).doesNotContain("Sign out");
            }
            for (String path : new String[]{"https://other.invalid", "//other.invalid", "/requests/../", "/orgs/private"}) {
                assertThat(request(browser, ACCESS.resolve("/oauth2/authorization/sotto?returnTo=" + encode(path)),
                        null).statusCode()).isEqualTo(400);
            }
        }
    }

    @Test
    void productionDecoderRequiresTheRegisteredIssuerAudienceAndKey(
            @Autowired JwtDecoderFactory<ClientRegistration> factory, @Autowired ClientRegistrationRepository clients)
            throws Exception {
        var decoder = factory.createDecoder(clients.findByRegistrationId("sotto"));
        var settings = ProtocolFixture.JSON.readTree(Path.of(System.getProperty("sotto.protocol.connection")).toFile());
        Path issuerKey = Path.of(settings.required("deployment_key_path").asString()).resolveSibling("issuer.pem");
        String pem = Files.readString(issuerKey).replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "").replaceAll("\\s", "");
        var privateKey = (ECPrivateKey) KeyFactory.getInstance("EC").generatePrivate(
                new PKCS8EncodedKeySpec(Base64.getDecoder().decode(pem)));
        try (var browser = FIXTURE.httpClient()) {
            var jwks = request(browser, FIXTURE.endpoint("/jwks"), null);
            String kid = ProtocolFixture.JSON.readTree(jwks.body()).required("keys").get(0).required("kid").asString();
            for (String variant : List.of("valid", "issuer", "audience", "expired", "key")) {
                Instant now = Instant.now();
                var claims = new JWTClaimsSet.Builder().subject("fixture-user")
                        .issuer(variant.equals("issuer") ? "https://other.invalid" : FIXTURE.issuer().toString())
                        .audience(variant.equals("audience") ? "another-client" : FIXTURE.clientId())
                        .issueTime(Date.from(now.minusSeconds(240)))
                        .expirationTime(Date.from(now.plusSeconds(variant.equals("expired") ? -180 : 60))).build();
                var token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(kid).build(), claims);
                token.sign(new ECDSASigner(variant.equals("key") ? FIXTURE.deploymentKey().toECPrivateKey() : privateKey));
                if (variant.equals("valid")) {
                    assertThat(decoder.decode(token.serialize()).getSubject()).isEqualTo("fixture-user");
                } else {
                    assertThatThrownBy(() -> decoder.decode(token.serialize())).as(variant).isInstanceOf(JwtException.class);
                }
            }
        }
    }

    private record Attempt(URI authorisation, String cookie) {}

    private static Attempt begin(HttpClient browser) throws Exception {
        var signedOut = request(browser, ACCESS.resolve(RETURN), null);
        assertThat(signedOut.statusCode()).isEqualTo(302);
        URI login = ACCESS.resolve(location(signedOut));
        assertThat(login.getPath()).isEqualTo("/oauth2/authorization/sotto");
        assertThat(query(login).get("returnTo")).isEqualTo(RETURN);
        var start = request(browser, login, null);
        assertThat(start.statusCode()).isEqualTo(302);
        URI authorisation = location(start);
        Map<String, String> params = query(authorisation);
        assertThat(params.get("code_challenge_method")).isEqualTo("S256");
        assertThat(params.get("nonce")).isNotBlank();
        assertThat(params.get("redirect_uri")).isEqualTo(FIXTURE.callback().toString());
        return new Attempt(authorisation, accessCookie(start));
    }

    private static String accessCookie(java.net.http.HttpResponse<?> response) {
        String header = response.headers().allValues("Set-Cookie").stream()
                .filter(value -> value.startsWith(COOKIE + "=")).findFirst().orElseThrow();
        var fields = java.util.Arrays.stream(header.split(";")).skip(1)
                .map(value -> value.trim().toLowerCase(java.util.Locale.ROOT)).toList();
        assertThat(fields).contains("secure", "httponly", "samesite=lax", "path=/")
                .noneMatch(field -> field.startsWith("domain="));
        return cookie(response, COOKIE);
    }

    private static String loginToSotto(HttpClient browser) throws Exception {
        URI sotto = FIXTURE.issuer().resolve("/");
        var start = request(browser, sotto.resolve("/auth/github/login?redirect_uri=" + encode(sotto.toString())
                + "&state=application-gate"), null);
        String state = query(location(start)).get("state");
        var callback = request(browser, sotto.resolve("/auth/github/callback?state=" + encode(state) + "&code=fixture-alice"), null);
        return cookie(callback, "sotto_session");
    }
}
