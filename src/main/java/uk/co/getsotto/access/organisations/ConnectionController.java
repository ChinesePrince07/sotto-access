package uk.co.getsotto.access.organisations;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataAccessException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.TransactionException;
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
    private record Receipt(String fingerprint, OrganisationConnections.Attempt attempt,
                           OrganisationConnections.State state) implements java.io.Serializable {}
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
        var session = request.getSession();
        String fingerprint = fingerprint(codes[0]);
        Receipt staged;
        try {
            synchronized (WebUtils.getSessionMutex(session)) {
                var recent = receipts(session);
                for (var previous : recent.values()) {
                    if (previous.fingerprint().equals(fingerprint)) return redirect(previous, response);
                }
                var attempt = connections.stage(codes[0]);
                staged = new Receipt(fingerprint, attempt, OrganisationConnections.State.UNAVAILABLE);
                recent.put(attempt.id(), staged);
                if (recent.size() > 8) recent.pollFirstEntry();
                session.setAttribute(ATTEMPT, recent);
            }
        } catch (OrganisationConnections.MetadataUnavailable | DataAccessException | TransactionException failure) {
            return setupUnavailable(response, model);
        } catch (Failure failure) {
            return OrganisationConnections.ended(failure)
                    ? result(OrganisationConnections.State.RESTART, null, model)
                    : setupUnavailable(response, model);
        }
        return complete(staged, session, response);
    }

    private String setupUnavailable(HttpServletResponse response, Model model) {
        response.setStatus(503);
        return result(OrganisationConnections.State.UNAVAILABLE, null, model);
    }

    private static String fingerprint(String code) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException(failure);
        }
    }

    private static String redirect(Receipt receipt, HttpServletResponse response) {
        response.setStatus(303);
        response.setHeader("Location", "/access/setup/results/" + receipt.attempt().id());
        return null;
    }

    @GetMapping("/access/setup/results/{id}")
    String receipt(@PathVariable UUID id, HttpSession session, Model model, HttpServletResponse response) {
        Receipt receipt;
        synchronized (WebUtils.getSessionMutex(session)) {
            receipt = receipts(session).get(id);
        }
        if (receipt == null) return missingReceipt(response, model);
        return result(receipt.state(), receipt.attempt(), model);
    }

    @PostMapping("/access/setup/retry")
    String retry(@RequestParam UUID id, HttpSession session, HttpServletResponse response, Model model) {
        Receipt receipt;
        synchronized (WebUtils.getSessionMutex(session)) {
            receipt = receipts(session).get(id);
        }
        if (receipt == null) return missingReceipt(response, model);
        return complete(receipt, session, response);
    }

    private String missingReceipt(HttpServletResponse response, Model model) {
        response.setStatus(404);
        return result(OrganisationConnections.State.RESTART, null, model);
    }

    private String complete(Receipt receipt, HttpSession session, HttpServletResponse response) {
        OrganisationConnections.State state;
        try {
            state = connections.resume(receipt.attempt());
        } catch (DataAccessException | TransactionException failure) {
            // The receipt was saved before confirmation. A fresh request or the worker can resume it.
            state = OrganisationConnections.State.UNAVAILABLE;
        }
        synchronized (WebUtils.getSessionMutex(session)) {
            var recent = receipts(session);
            recent.replace(receipt.attempt().id(), new Receipt(receipt.fingerprint(), receipt.attempt(), state));
            session.setAttribute(ATTEMPT, recent);
        }
        return redirect(receipt, response);
    }

    @GetMapping("/orgs/{org}/connection")
    String view(@PathVariable String org, @AuthenticationPrincipal SottoIdentity actor,
            HttpServletResponse response, Model model) {
        var state = connections.forMember(org, actor);
        model.addAttribute("connectionView", true);
        model.addAttribute("org", org);
        if (state == OrganisationConnections.State.FORBIDDEN) response.setStatus(403);
        if (state == OrganisationConnections.State.UNAVAILABLE) response.setStatus(503);
        return result(state, null, model);
    }

    @SuppressWarnings("unchecked")
    private static LinkedHashMap<UUID, Receipt> receipts(HttpSession session) {
        var entries = (LinkedHashMap<UUID, Receipt>) session.getAttribute(ATTEMPT);
        return entries == null ? new LinkedHashMap<>() : entries;
    }

    private String result(OrganisationConnections.State state, OrganisationConnections.Attempt attempt, Model model) {
        model.addAttribute("state", state.name());
        model.addAttribute("attempt", attempt);
        return "connection-state";
    }
}
