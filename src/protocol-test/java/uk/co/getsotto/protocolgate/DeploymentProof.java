package uk.co.getsotto.protocolgate;

import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import com.nimbusds.jose.jwk.ECKey;

record DeploymentProof(String input, String signature, String digest) {

    private static final String LABEL = "access";
    private static final String ALGORITHM = "ecdsa-p256-sha256";

    enum Signer {
        AUTHLETE, JDK
    }

    static DeploymentProof sign(Signer implementation, ECKey key, String method, URI target, byte[] body,
            Instant created) throws Exception {
        if (implementation == Signer.AUTHLETE) {
            var proof = uk.co.getsotto.access.sotto.DeploymentProof.sign(key, method, target, body, created);
            return new DeploymentProof(proof.input(), proof.signature(), proof.digest());
        }
        String digest = body == null ? null
                : "sha-256=:" + Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(body)) + ":";
        String nonce = UUID.randomUUID().toString();
        Instant expires = created.plusSeconds(60);
        return jdk(key, method, target, digest, created, expires, nonce);
    }

    void addTo(HttpRequest.Builder request) {
        request.header("Signature-Input", input).header("Signature", signature);
        if (digest != null) {
            request.header("Content-Digest", digest);
        }
    }

    private static DeploymentProof jdk(ECKey key, String method, URI target, String digest, Instant created,
            Instant expires, String nonce) throws Exception {
        // An independent comparison for this fixture's fixed component set. The JDK handles
        // the ECDSA operation, while Authlete also handles RFC 9421 field serialization.
        String covered = digest == null ? "\"@method\" \"@target-uri\""
                : "\"@method\" \"@target-uri\" \"content-digest\"";
        String parameters = "(%s);created=%d;expires=%d;nonce=\"%s\";keyid=\"%s\";alg=\"%s\""
                .formatted(covered, created.getEpochSecond(), expires.getEpochSecond(), nonce, key.getKeyID(), ALGORITHM);
        String digestLine = digest == null ? "" : "\n\"content-digest\": " + digest;
        String base = "\"@method\": %s\n\"@target-uri\": %s%s\n\"@signature-params\": %s"
                .formatted(method, target.toASCIIString(), digestLine, parameters);
        Signature signer = Signature.getInstance("SHA256withECDSAinP1363Format");
        signer.initSign(key.toECPrivateKey());
        signer.update(base.getBytes(StandardCharsets.US_ASCII));
        return new DeploymentProof(LABEL + "=" + parameters,
                LABEL + "=:" + Base64.getEncoder().encodeToString(signer.sign()) + ":", digest);
    }
}
