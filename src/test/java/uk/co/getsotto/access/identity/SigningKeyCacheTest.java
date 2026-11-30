package uk.co.getsotto.access.identity;

import java.net.URI;
import java.time.Instant;
import java.util.Date;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class SigningKeyCacheTest {
    @Test
    void successiveSignInsFetchThePublishedSigningKeyOnce() throws Exception {
        var key = new ECKeyGenerator(Curve.P_256).keyID("issuer").generate();
        var issuer = "https://sotto.example/integrations/access/oidc";
        var jwks = URI.create(issuer + "/jwks");
        var transport = mock(JdkClientHttpRequestFactory.class);
        when(transport.createRequest(jwks, HttpMethod.GET)).thenAnswer(invocation -> {
            var request = new MockClientHttpRequest(HttpMethod.GET, jwks);
            request.setResponse(new MockClientHttpResponse(new JWKSet(key.toPublicJWK()).toString().getBytes(UTF_8), 200));
            return request;
        });
        var registration = ClientRegistration.withRegistrationId("sotto").clientId("access")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .issuerUri(issuer).jwkSetUri(jwks.toString()).authorizationUri(issuer + "/authorize")
                .tokenUri(issuer + "/token").redirectUri("https://access.example/login/oauth2/code/sotto").build();
        var factory = new SottoLogin().idTokenDecoderFactory(transport);
        for (String subject : new String[]{"alice", "bob"}) {
            var now = Instant.now();
            var claims = new JWTClaimsSet.Builder().issuer(issuer).audience("access").subject(subject)
                    .issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(120))).build();
            var token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("issuer").build(), claims);
            token.sign(new ECDSASigner(key));
            assertThat(factory.createDecoder(registration).decode(token.serialize()).getSubject()).isEqualTo(subject);
        }
        verify(transport, times(1)).createRequest(jwks, HttpMethod.GET);
    }
}
