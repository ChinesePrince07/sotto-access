package uk.co.getsotto.access.identity;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Objects;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("access.sotto")
public record SottoRegistration(URI issuer, URI callback, String clientId, Path privateKey, Path publicKey) {
    public SottoRegistration {
        requireEndpoint(issuer, "/integrations/access/oidc", false);
        requireEndpoint(callback, "/login/oauth2/code/sotto", true);
        if (issuer.getHost().equalsIgnoreCase(callback.getHost())) {
            throw new IllegalArgumentException("Access and Sotto require distinct cookie hosts");
        }
        if (clientId == null || !clientId.matches("[A-Za-z0-9._-]{1,128}")) {
            throw new IllegalArgumentException("Invalid registered Sotto client id");
        }
        Objects.requireNonNull(privateKey, "private key file required");
        Objects.requireNonNull(publicKey, "public key file required");
    }

    private static void requireEndpoint(URI uri, String path, boolean allowLocalCallback) {
        if (uri == null || uri.getHost() == null || uri.getRawUserInfo() != null || uri.getRawQuery() != null
                || uri.getRawFragment() != null || !path.equals(uri.getRawPath())
                || !("https".equals(uri.getScheme()) || (allowLocalCallback && "http".equals(uri.getScheme())
                && "127.0.0.1".equals(uri.getHost())))) {
            throw new IllegalArgumentException("Invalid configured Sotto endpoint for " + path);
        }
    }

    public ECKey loadKey() throws Exception {
        KeyFactory factory = KeyFactory.getInstance("EC");
        var secret = (ECPrivateKey) factory.generatePrivate(new PKCS8EncodedKeySpec(pem(privateKey, "PRIVATE KEY")));
        var pub = (ECPublicKey) factory.generatePublic(new X509EncodedKeySpec(pem(publicKey, "PUBLIC KEY")));
        if (!Curve.P_256.equals(Curve.forECParameterSpec(pub.getParams()))
                || !Curve.P_256.equals(Curve.forECParameterSpec(secret.getParams()))) {
            throw new IllegalArgumentException("The deployment key must use P-256");
        }
        var key = new ECKey.Builder(Curve.P_256, pub).privateKey(secret).algorithm(JWSAlgorithm.ES256)
                .keyID(clientId).build();
        var check = java.security.Signature.getInstance("SHA256withECDSA");
        check.initSign(secret);
        byte[] proof = check.sign();
        check.initVerify(pub);
        if (!check.verify(proof)) throw new IllegalArgumentException("Deployment key files do not match");
        return key;
    }

    private static byte[] pem(Path path, String label) throws Exception {
        return Base64.getDecoder().decode(Files.readString(path).replace("-----BEGIN " + label + "-----", "")
                .replace("-----END " + label + "-----", "").replaceAll("\\s", ""));
    }
}
