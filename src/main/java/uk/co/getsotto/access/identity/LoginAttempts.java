package uk.co.getsotto.access.identity;

import java.util.LinkedHashMap;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.web.util.WebUtils;

/** Keep each tab's PKCE verifier, nonce and return path together until its callback consumes them. */
final class LoginAttempts implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {
    private static final String ATTEMPTS = LoginAttempts.class.getName();
    private static final int MAX_PENDING = 8;

    @Override
    public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
        return find(request, false);
    }

    @Override
    public void saveAuthorizationRequest(OAuth2AuthorizationRequest attempt, HttpServletRequest request,
            HttpServletResponse response) {
        if (attempt == null) {
            removeAuthorizationRequest(request, response);
            return;
        }
        String path = (String) request.getAttribute(LoginBoundary.RETURN_PATH);
        var saved = OAuth2AuthorizationRequest.from(attempt)
                .attributes(attrs -> attrs.put(LoginBoundary.RETURN_PATH, LoginBoundary.allowed(path) ? path : "/"))
                .build();
        HttpSession session = request.getSession();
        synchronized (WebUtils.getSessionMutex(session)) {
            var pending = pending(session);
            pending.put(saved.getState(), saved);
            if (pending.size() > MAX_PENDING) pending.pollFirstEntry();
            session.setAttribute(ATTEMPTS, pending);
        }
    }

    @Override
    public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request, HttpServletResponse response) {
        var attempt = find(request, true);
        if (attempt != null) request.setAttribute(LoginBoundary.RETURN_PATH, attempt.getAttribute(LoginBoundary.RETURN_PATH));
        return attempt;
    }

    private static OAuth2AuthorizationRequest find(HttpServletRequest request, boolean consume) {
        HttpSession session = request.getSession(false);
        String[] states = request.getParameterValues("state");
        if (session == null || states == null || states.length != 1) return null;
        synchronized (WebUtils.getSessionMutex(session)) {
            var pending = pending(session);
            if (!consume) return pending.get(states[0]);
            var attempt = pending.remove(states[0]);
            if (pending.isEmpty()) session.removeAttribute(ATTEMPTS);
            else session.setAttribute(ATTEMPTS, pending);
            return attempt;
        }
    }

    @SuppressWarnings("unchecked")
    private static LinkedHashMap<String, OAuth2AuthorizationRequest> pending(HttpSession session) {
        var existing = (LinkedHashMap<String, OAuth2AuthorizationRequest>) session.getAttribute(ATTEMPTS);
        return existing != null ? existing : new LinkedHashMap<>();
    }
}
