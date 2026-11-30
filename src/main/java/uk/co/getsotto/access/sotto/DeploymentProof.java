package uk.co.getsotto.access.sotto;

import java.net.URI;
import java.net.http.HttpRequest;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import com.authlete.hms.ComponentIdentifier;
import com.authlete.hms.ComponentValueProvider;
import com.authlete.hms.SignatureBaseBuilder;
import com.authlete.hms.SignatureField;
import com.authlete.hms.SignatureInputField;
import com.authlete.hms.SignatureMetadata;
import com.authlete.hms.SignatureMetadataParameters;
import com.authlete.hms.impl.JoseHttpSigner;
import com.nimbusds.jose.jwk.ECKey;

public record DeploymentProof(String input, String signature, String digest) {

    private static final String LABEL = "access";
    private static final String ALGORITHM = "ecdsa-p256-sha256";

    public static DeploymentProof sign(ECKey key, String method, URI target, byte[] body, Instant created) throws Exception {
        String digest = body == null ? null
                : "sha-256=:" + Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(body)) + ":";
        var values = new ComponentValueProvider().setMethod(method).setTargetUri(target);
        var methodComponent = new ComponentIdentifier("@method");
        var targetComponent = new ComponentIdentifier("@target-uri");
        var components = digest == null ? List.of(methodComponent, targetComponent)
                : List.of(methodComponent, targetComponent, new ComponentIdentifier("content-digest"));
        if (digest != null) {
            values.setHeaders(Map.of("content-digest", List.of(digest)));
        }
        var parameters = new SignatureMetadataParameters()
                .setCreated(created)
                .setKeyid(key.getKeyID())
                .setAlg(ALGORITHM)
                .setNonce(UUID.randomUUID().toString())
                .setExpires(created.plusSeconds(60));
        var metadata = new SignatureMetadata(components, parameters);
        byte[] bytes = new SignatureBaseBuilder(values).build(metadata).sign(new JoseHttpSigner(key));
        return new DeploymentProof(new SignatureInputField(Map.of(LABEL, metadata)).serialize(),
                new SignatureField(Map.of(LABEL, bytes)).serialize(), digest);
    }

    public void addTo(HttpRequest.Builder request) {
        request.header("Signature-Input", input).header("Signature", signature);
        if (digest != null) {
            request.header("Content-Digest", digest);
        }
    }

    @Override
    public String toString() {
        return "DeploymentProof[redacted]";
    }
}
