package uk.co.getsotto.access.identity;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

/** Let Spring match state and consume the same attempt that holds the validated return path. */
final class LoginAttempts implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {
    private final HttpSessionOAuth2AuthorizationRequestRepository sessions = new HttpSessionOAuth2AuthorizationRequestRepository();

    @Override
    public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
        return sessions.loadAuthorizationRequest(request);
    }

    @Override
    public void saveAuthorizationRequest(OAuth2AuthorizationRequest attempt, HttpServletRequest request,
            HttpServletResponse response) {
        if (attempt != null) {
            String path = (String) request.getAttribute(LoginBoundary.RETURN_PATH);
            attempt = OAuth2AuthorizationRequest.from(attempt)
                    .attributes(attrs -> attrs.put(LoginBoundary.RETURN_PATH, LoginBoundary.allowed(path) ? path : "/"))
                    .build();
        }
        sessions.saveAuthorizationRequest(attempt, request, response);
    }

    @Override
    public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request, HttpServletResponse response) {
        var attempt = sessions.removeAuthorizationRequest(request, response);
        if (attempt != null) request.setAttribute(LoginBoundary.RETURN_PATH, attempt.getAttribute(LoginBoundary.RETURN_PATH));
        return attempt;
    }
}
