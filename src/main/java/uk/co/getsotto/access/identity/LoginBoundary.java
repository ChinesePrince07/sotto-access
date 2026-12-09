package uk.co.getsotto.access.identity;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

/** Keep navigation local to Access and bind the callback to its registered external URL. */
final class LoginBoundary extends OncePerRequestFilter {
    static final String RETURN_PATH = LoginBoundary.class.getName() + ".returnPath";
    private static final String REQUEST_PATH =
            "/requests/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
    private static final String IDENTIFIER = "[A-Za-z0-9_-]{1,128}";
    private static final String ORGANISATION = "/orgs/" + IDENTIFIER + "/";
    private static final Pattern UNPAGINATED_ORGANISATION_PATH = Pattern.compile(ORGANISATION + "(?:connection|reviews/next)");
    private static final Pattern PATH_WITH_OPTIONAL_PAGE = Pattern.compile(
            "(?:" + REQUEST_PATH + "|" + ORGANISATION
                    + "(?:reviews(?:/awaiting-grant)?|environments(?:/" + IDENTIFIER + "(?:/(?:unpublish|edit-label))?)?))"
                    + "(?:[?]page=0*([1-9][0-9]{0,9}))?");
    private final SottoRegistration registration;

    LoginBoundary(SottoRegistration registration) {
        this.registration = registration;
    }

    static boolean allowed(String path) {
        if (path == null) return false;
        if ("/".equals(path) || UNPAGINATED_ORGANISATION_PATH.matcher(path).matches()) return true;
        var page = PATH_WITH_OPTIONAL_PAGE.matcher(path);
        return page.matches() && (page.group(1) == null || Long.parseLong(page.group(1)) <= Integer.MAX_VALUE);
    }

    static void startSignIn(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String target = request.getRequestURI();
        if (!"GET".equals(request.getMethod()) || !allowed(target)) {
            response.sendError(401);
            return;
        }
        if (PATH_WITH_OPTIONAL_PAGE.matcher(target).matches()) {
            String[] pages = request.getParameterValues("page");
            if (pages != null) {
                if (pages.length != 1 || !allowed(target + "?page=" + pages[0])) {
                    response.sendError(400);
                    return;
                }
                target += "?page=" + pages[0];
            }
        }
        response.sendRedirect("/oauth2/authorization/sotto?returnTo=" + URLEncoder.encode(target, StandardCharsets.UTF_8));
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
