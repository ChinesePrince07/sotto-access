package uk.co.getsotto.access.sotto;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.time.Instant;

import com.nimbusds.jose.jwk.ECKey;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;
import uk.co.getsotto.access.identity.SottoRegistration;

/** Backend transport for the pinned v1 contract. Route adapters live in this package. */
@Component
@ConditionalOnProperty(name = "access.sotto.enabled", havingValue = "true")
public final class SottoClient {
    private final URI base;
    private final HttpClient http;
    private final ECKey key;
    private final JsonMapper json;

    SottoClient(SottoRegistration registration, HttpClient http, ECKey key, JsonMapper json) {
        this.base = registration.issuer().resolve("/integrations/access/v1/");
        this.http = http;
        this.key = key;
        this.json = json;
    }

    <T> T signedGet(String route, Class<T> type) throws Failure {
        return signed(route, null, type);
    }

    <T> T signedPost(String route, Object payload, Class<T> type) throws Failure {
        return signed(route, json.writeValueAsBytes(payload), type);
    }

    <T> T scopedGet(OrganisationCredential credential, String route, Class<T> type) throws Failure {
        var request = request("orgs/" + credential.orgId + "/" + checkedRoute(route))
                .header("Authorization", "Bearer " + credential.token).GET();
        return exchange(request, type);
    }

    private <T> T signed(String route, byte[] body, Class<T> type) throws Failure {
        var request = request(route);
        var target = request.build().uri();
        String method = body == null ? "GET" : "POST";
        if (body != null) request.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(body));
        try {
            DeploymentProof.sign(key, method, target, body, Instant.now()).addTo(request);
        } catch (Exception failure) {
            throw new IllegalStateException("Could not sign the Sotto request", failure);
        }
        return exchange(request, type);
    }

    private HttpRequest.Builder request(String route) {
        return HttpRequest.newBuilder(base.resolve(checkedRoute(route)))
                .timeout(Duration.ofSeconds(10)).header("Accept", "application/json");
    }

    private static String checkedRoute(String route) {
        URI relative = URI.create(route);
        // All v1 path parameters use Sotto's opaque ID alphabet. A caller cannot switch origins
        // or escape the organisation prefix, even through an encoded path separator.
        if (relative.isAbsolute() || relative.getRawAuthority() != null || relative.getRawFragment() != null
                || !relative.getRawPath().matches("[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*")) {
            throw new IllegalArgumentException("Expected a relative Sotto API route");
        }
        return route;
    }

    private <T> T exchange(HttpRequest.Builder request, Class<T> type) throws Failure {
        HttpResponse<byte[]> response;
        try {
            response = http.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
        } catch (HttpTimeoutException timeout) {
            throw new Failure(Kind.TIMEOUT, 0, null);
        } catch (IOException unavailable) {
            throw new Failure(Kind.UNAVAILABLE, 0, null);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Failure(Kind.INTERRUPTED, 0, null);
        }
        int status = response.statusCode();
        if (status < 200 || status >= 300) {
            Kind kind = switch (status) {
                case 401 -> Kind.UNAUTHENTICATED;
                case 403 -> Kind.FORBIDDEN;
                case 404 -> Kind.NOT_FOUND;
                case 409 -> Kind.CONFLICT;
                case 429 -> Kind.RATE_LIMITED;
                default -> status >= 500 ? Kind.UNAVAILABLE : Kind.UNEXPECTED;
            };
            String code = response.headers().firstValue("X-Sotto-Error-Code")
                    .filter(value -> value.matches("[a-z0-9_]{1,80}")).orElse(null);
            throw new Failure(kind, status, code);
        }
        if (status != (type == Void.class ? 204 : 200)) throw new Failure(Kind.INVALID_RESPONSE, status, null);
        if (type == Void.class) return null;
        try {
            T result = json.readValue(response.body(), type);
            if (result != null) return result;
        } catch (tools.jackson.core.JacksonException malformed) {
            // Upstream bodies can contain credentials. Keep parser excerpts out of exceptions.
        }
        throw new Failure(Kind.INVALID_RESPONSE, status, null);
    }

    record OrganisationCredential(String orgId, String token) {
        OrganisationCredential {
            if (orgId == null || !orgId.matches("[A-Za-z0-9_-]{1,128}") || token == null || token.isBlank()) {
                throw new IllegalArgumentException("Invalid scoped Sotto credential");
            }
        }

        @Override
        public String toString() { return "OrganisationCredential[redacted]"; }
    }

    public enum Kind { UNAUTHENTICATED, FORBIDDEN, NOT_FOUND, CONFLICT, RATE_LIMITED, TIMEOUT, UNAVAILABLE,
        INTERRUPTED, INVALID_RESPONSE, UNEXPECTED }

    public static final class Failure extends Exception {
        private final Kind kind;
        private final int status;
        private final String code;

        Failure(Kind kind, int status, String code) {
            super("Sotto request failed (" + kind + ")");
            this.kind = kind;
            this.status = status;
            this.code = code;
        }

        public Kind kind() { return kind; }
        public int status() { return status; }
        public String code() { return code; }
    }
}
