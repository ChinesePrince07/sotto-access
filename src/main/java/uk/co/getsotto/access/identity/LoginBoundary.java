package uk.co.getsotto.access.identity;

import java.io.IOException;
import java.net.URI;
import java.util.regex.Pattern;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

/** Keep navigation local to Access and bind the callback to its registered external URL. */
final class LoginBoundary extends OncePerRequestFilter {
    static final String RETURN_PATH = LoginBoundary.class.getName() + ".returnPath";
    private static final Pattern REQUEST = Pattern.compile(
            "/requests/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern ORGANISATION_PAGE = Pattern.compile(
            "/orgs/[A-Za-z0-9_-]{1,128}/(?:connection|reviews|environments(?:/[A-Za-z0-9_-]{1,128})?)");
    private final SottoRegistration registration;

    LoginBoundary(SottoRegistration registration) {
        this.registration = registration;
    }

    static boolean allowed(String path) {
        return "/".equals(path) || (path != null && (REQUEST.matcher(path).matches() || ORGANISATION_PAGE.matcher(path).matches()));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        String path = request.getServletPath();
        if (path.equals("/oauth2/authorization/sotto")) {
            String[] values = request.getParameterValues("returnTo");
            if (!"GET".equals(request.getMethod()) || (values != null && (values.length != 1 || !allowed(values[0])))) {
                response.sendError(400);
                return;
            }
            request.setAttribute(RETURN_PATH, values == null ? "/" : values[0]);
        } else if (path.startsWith("/login/oauth2/code/")) {
            String[] issuer = request.getParameterValues("iss");
            if (!"GET".equals(request.getMethod()) || !registration.callback().equals(URI.create(request.getRequestURL().toString()))
                    || (issuer != null && (issuer.length != 1 || !registration.issuer().toString().equals(issuer[0])))) {
                response.sendError(401);
                return;
            }
        }
        chain.doFilter(request, response);
    }
}
