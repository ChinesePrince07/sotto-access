package uk.co.getsotto.access.identity;

import java.io.Serializable;

import org.springframework.security.oauth2.core.oidc.user.OidcUser;

/** Identity established by Sotto. Organisation roles are checked separately for each workflow. */
public record SottoIdentity(String issuer, String userId) implements Serializable {
    static SottoIdentity from(OidcUser user) {
        return new SottoIdentity(user.getIssuer().toString(), user.getSubject());
    }
}
