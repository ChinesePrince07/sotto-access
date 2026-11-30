package uk.co.getsotto.access.organisations;

import java.util.LinkedHashMap;
import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.util.WebUtils;
import uk.co.getsotto.access.identity.SottoIdentity;
import uk.co.getsotto.access.sotto.SottoClient.Failure;

@Controller
@ConditionalOnProperty(name = "access.connections.enabled", havingValue = "true")
class ConnectionController {
    private static final String ATTEMPT = ConnectionController.class.getName() + ".attempt";
    private final OrganisationConnections connections;

    ConnectionController(OrganisationConnections connections) { this.connections = connections; }

    @GetMapping("/access/setup")
    String setup(HttpSession session, Model model) {
        synchronized (WebUtils.getSessionMutex(session)) {
            var latest = receipts(session).lastEntry();
            model.addAttribute("previousId", latest == null ? null : latest.getKey());
        }
        return "connection-setup";
    }

    @PostMapping(value = "/access/setup", consumes = "application/x-www-form-urlencoded")
    String accept(HttpServletRequest request, HttpServletResponse response, Model model) {
        String[] codes = request.getParameterValues("code");
        if (request.getQueryString() != null || codes == null || codes.length != 1
                || codes[0].isBlank() || codes[0].length() > 1024) {
            response.setStatus(400);
            return result(OrganisationConnections.State.RESTART, null, model);
        }
        try {
            var attempt = connections.stage(codes[0]);
            var session = request.getSession();
            synchronized (WebUtils.getSessionMutex(session)) {
                var recent = receipts(session);
                recent.put(attempt.id(), attempt);
                if (recent.size() > 8) recent.pollFirstEntry();
                session.setAttribute(ATTEMPT, recent);
            }
            return result(connections.resume(attempt), attempt, model);
        } catch (Failure failure) {
            return result(OrganisationConnections.ended(failure)
                    ? OrganisationConnections.State.RESTART : OrganisationConnections.State.UNAVAILABLE, null, model);
        }
    }

    @PostMapping("/access/setup/retry")
    String retry(@RequestParam UUID id, HttpSession session, Model model) {
        OrganisationConnections.Attempt attempt;
        synchronized (WebUtils.getSessionMutex(session)) {
            attempt = receipts(session).get(id);
        }
        return result(attempt == null ? OrganisationConnections.State.RESTART : connections.resume(attempt), attempt, model);
    }

    @GetMapping("/orgs/{org}/connection")
    String view(@PathVariable String org, @AuthenticationPrincipal SottoIdentity actor,
            HttpServletResponse response, Model model) {
        var state = connections.forMember(org, actor);
        model.addAttribute("connectionView", true);
        if (state == OrganisationConnections.State.FORBIDDEN) response.setStatus(403);
        if (state == OrganisationConnections.State.UNAVAILABLE) response.setStatus(503);
        return result(state, null, model);
    }

    @SuppressWarnings("unchecked")
    private static LinkedHashMap<UUID, OrganisationConnections.Attempt> receipts(HttpSession session) {
        var entries = (LinkedHashMap<UUID, OrganisationConnections.Attempt>) session.getAttribute(ATTEMPT);
        return entries == null ? new LinkedHashMap<>() : entries;
    }

    private String result(OrganisationConnections.State state, OrganisationConnections.Attempt attempt, Model model) {
        model.addAttribute("state", state.name());
        model.addAttribute("attempt", attempt);
        return "connection-state";
    }
}
