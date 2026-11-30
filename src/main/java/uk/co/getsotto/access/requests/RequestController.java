package uk.co.getsotto.access.requests;

import java.util.UUID;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import uk.co.getsotto.access.identity.SottoIdentity;
import uk.co.getsotto.access.organisations.OrganisationConnections.MetadataUnavailable;
import uk.co.getsotto.access.sotto.SottoClient.Failure;

@Controller
@ConditionalOnProperty(name = "access.connections.enabled", havingValue = "true")
class RequestController {
    private static final String ENVIRONMENT = "/orgs/{org}/environments/{environment}";
    private final AccessRequests requests;

    RequestController(AccessRequests requests) { this.requests = requests; }

    @GetMapping(ENVIRONMENT)
    String intake(@PathVariable String org, @PathVariable String environment,
            @AuthenticationPrincipal SottoIdentity actor, Model model) throws Failure {
        return environmentPage(org, environment, requests.inspect(actor, org, environment), model);
    }

    @PostMapping(path = ENVIRONMENT + "/requests", consumes = "application/x-www-form-urlencoded")
    String submit(@PathVariable String org, @PathVariable String environment, @RequestParam(required = false) String reason,
            @AuthenticationPrincipal SottoIdentity actor, Model model, HttpServletResponse response) throws Failure {
        var page = requests.submit(actor, org, environment, reason);
        if (page.open() != null) {
            response.setStatus(303);
            response.setHeader("Location", "/requests/" + page.open().id());
            return null;
        }
        if (page.problem() != null) model.addAttribute("reason", reason);
        response.setStatus(page.problem() == null ? 409 : 400);
        return environmentPage(org, environment, page, model);
    }

    private String environmentPage(String org, String environment, AccessRequests.Page page, Model model) {
        model.addAttribute("org", org);
        model.addAttribute("environment", environment);
        model.addAttribute("page", page);
        return "published-environment";
    }

    @GetMapping("/requests/{id}")
    String detail(@PathVariable UUID id, @AuthenticationPrincipal SottoIdentity actor, Model model) {
        model.addAttribute("detail", requests.detail(actor, id));
        return "request-detail";
    }

    @ExceptionHandler({Failure.class, MetadataUnavailable.class})
    String unavailable(HttpServletResponse response, Model model) {
        return message(response, model, 503, "Sotto is temporarily unavailable. Try again shortly.");
    }

    @ExceptionHandler(AccessDeniedException.class)
    String forbidden(HttpServletResponse response, Model model) {
        return message(response, model, 403, "Current organisation membership is required.");
    }

    @ExceptionHandler(AccessRequests.Missing.class)
    String missing(HttpServletResponse response, Model model) {
        return message(response, model, 404, "This page is unavailable.");
    }

    private String message(HttpServletResponse response, Model model, int status, String message) {
        response.setStatus(status);
        model.addAttribute("message", message);
        return "catalogue-message";
    }
}
