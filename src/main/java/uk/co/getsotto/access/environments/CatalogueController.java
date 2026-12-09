package uk.co.getsotto.access.environments;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.util.UriComponentsBuilder;
import uk.co.getsotto.access.identity.SottoIdentity;
import uk.co.getsotto.access.organisations.OrganisationConnections.MetadataUnavailable;
import uk.co.getsotto.access.sotto.SottoClient.Failure;

@Controller
@RequestMapping(CatalogueController.CATALOGUE)
@ConditionalOnProperty(name = "access.connections.enabled", havingValue = "true")
class CatalogueController {
    static final String CATALOGUE = "/orgs/{org}/environments";
    private static final String EDIT_LABEL = "/{environment}/edit-label";
    private final EnvironmentCatalogue catalogue;

    CatalogueController(EnvironmentCatalogue catalogue) { this.catalogue = catalogue; }

    @GetMapping
    String catalogue(@PathVariable String org, @RequestParam(defaultValue = "1") int page,
            @RequestParam(name = "q", defaultValue = "") String query,
            @AuthenticationPrincipal SottoIdentity actor, Model model) throws Failure {
        String search = query.strip();
        var result = catalogue.list(actor, org, page, search);
        model.addAttribute("catalogue", result);
        model.addAttribute("org", org);
        model.addAttribute("page", page);
        model.addAttribute("search", search);
        if (page > 1) model.addAttribute("previousPage", cataloguePath(org, page - 1, search));
        if (result.hasNext()) model.addAttribute("nextPage", cataloguePath(org, page + 1, search));
        if (page > 2 && result.entries().isEmpty()) model.addAttribute("firstPage", cataloguePath(org, null, search));
        return "catalogue";
    }

    private static String cataloguePath(String org, Integer page, String search) {
        var path = UriComponentsBuilder.fromPath(CATALOGUE);
        if (page != null) path.queryParam("page", page);
        if (search.isEmpty()) return path.encode().buildAndExpand(org).toUriString();
        return path.queryParam("q", "{search}").encode().buildAndExpand(org, search).toUriString();
    }

    @GetMapping(EDIT_LABEL)
    String labelForm(@PathVariable String org, @PathVariable String environment, @RequestParam(defaultValue = "1") int page,
            @AuthenticationPrincipal SottoIdentity actor, Model model) throws Failure {
        EnvironmentCatalogue.validatePage(page);
        var current = catalogue.labelForEdit(actor, org, environment);
        return labelForm(org, environment, page, current.label(), current.version(), model);
    }

    @PostMapping(path = EDIT_LABEL, consumes = "application/x-www-form-urlencoded")
    String editLabel(@PathVariable String org, @PathVariable String environment, @RequestParam long version,
            @RequestParam String label, @RequestParam(defaultValue = "1") int page,
            @AuthenticationPrincipal SottoIdentity actor, Model model, HttpServletResponse response) {
        EnvironmentCatalogue.validatePage(page);
        try {
            catalogue.editLabel(actor, org, environment, version, label);
        } catch (EnvironmentCatalogue.InvalidInput invalid) {
            response.setStatus(400);
            model.addAttribute("problem", invalid.getMessage());
            model.addAttribute("invalidLabel", true);
            return labelForm(org, environment, page, label, version, model);
        } catch (EnvironmentCatalogue.StaleEdit stale) {
            response.setStatus(409);
            model.addAttribute("problem", "The publication changed while you were editing. Check the current label before saving again.");
            return labelForm(org, environment, page, stale.current.label(), stale.current.version(), model);
        } catch (Failure | MetadataUnavailable | DataAccessResourceFailureException failure) {
            var destination = UriComponentsBuilder.fromPath(CATALOGUE + EDIT_LABEL);
            if (page > 1) destination.queryParam("page", page);
            model.addAttribute("returnPath", destination.encode().buildAndExpand(org, environment).toUriString());
            model.addAttribute("returnLabel", "Return to label editor");
            return unavailableError(response, model, failure);
        }
        return showEnvironment(org, environment, page, response);
    }

    private String labelForm(String org, String environment, int page, String label, long version, Model model) {
        model.addAttribute("org", org);
        model.addAttribute("environment", environment);
        model.addAttribute("page", page);
        model.addAttribute("label", label);
        model.addAttribute("version", version);
        return "edit-environment-label";
    }

    @PostMapping(consumes = "application/x-www-form-urlencoded")
    String publish(@PathVariable String org, @RequestParam String environment, @RequestParam String label,
            @RequestParam(defaultValue = "1") int page, @RequestParam(name = "q", defaultValue = "") String query,
            @AuthenticationPrincipal SottoIdentity actor, Model model, HttpServletResponse response) {
        try {
            return publishAndShowResult(org, environment, label, page, query, actor, model, response);
        } catch (Failure | MetadataUnavailable | DataAccessResourceFailureException failure) {
            model.addAttribute("returnPath", cataloguePath(org, page > 1 ? page : null, query.strip()));
            model.addAttribute("returnLabel", "Return to catalogue");
            return unavailableError(response, model, failure);
        }
    }

    private String publishAndShowResult(String org, String environment, String label, int page, String query,
            SottoIdentity actor, Model model, HttpServletResponse response) throws Failure {
        String environmentId;
        try {
            environmentId = catalogue.publish(actor, org, environment, label);
        } catch (EnvironmentCatalogue.InvalidInput | EnvironmentCatalogue.Missing | EnvironmentCatalogue.AlreadyPublished problem) {
            String view = catalogue(org, page, query, actor, model);
            String message = switch (problem) {
                case EnvironmentCatalogue.Missing ignored -> "Sotto could not find that environment in this organisation.";
                case EnvironmentCatalogue.AlreadyPublished conflict -> conflict.currentLabel == null
                        ? "This environment already has a published label."
                        : "This environment is already published as “%s”.".formatted(conflict.currentLabel);
                default -> problem.getMessage();
            };
            model.addAttribute("problem", message);
            var input = problem instanceof EnvironmentCatalogue.InvalidInput invalid
                    ? invalid.input : EnvironmentCatalogue.Input.ENVIRONMENT;
            model.addAttribute("invalidInput", input.name());
            model.addAttribute("enteredEnvironment", environment);
            model.addAttribute("enteredLabel", label);
            response.setStatus(problem instanceof EnvironmentCatalogue.AlreadyPublished ? 409 : 400);
            return view;
        }
        return showEnvironment(org, environmentId, page, response);
    }

    private static String showEnvironment(String org, String environment, int page, HttpServletResponse response) {
        var destination = "/orgs/" + org + "/environments/" + environment;
        response.setStatus(303);
        response.setHeader("Location", page > 1 ? destination + "?page=" + page : destination);
        return null;
    }

    @ExceptionHandler({Failure.class, MetadataUnavailable.class, DataAccessResourceFailureException.class})
    String unavailable(HttpServletRequest request, HttpServletResponse response, Model model, Exception failure) {
        model.addAttribute("retryRead", "GET".equals(request.getMethod()));
        return unavailableError(response, model, failure);
    }

    @ExceptionHandler(AccessDeniedException.class)
    String forbidden(HttpServletResponse response, Model model) {
        return error(response, model, 403, "You do not have access to this action or environment.");
    }

    @ExceptionHandler(EnvironmentCatalogue.Missing.class)
    String missing(HttpServletResponse response, Model model) {
        return error(response, model, 404, "This environment is not available for requests.");
    }

    @ExceptionHandler(EnvironmentCatalogue.InvalidInput.class)
    String invalid(EnvironmentCatalogue.InvalidInput invalid, HttpServletResponse response, Model model) {
        return error(response, model, 400, invalid.getMessage());
    }

    private String unavailableError(HttpServletResponse response, Model model, Exception failure) {
        String message = failure instanceof DataAccessResourceFailureException
                ? "Sotto Access is temporarily unavailable. Try again shortly."
                : "Sotto is temporarily unavailable. Try again shortly.";
        return error(response, model, 503, message);
    }

    private String error(HttpServletResponse response, Model model, int status, String message) {
        response.setStatus(status);
        model.addAttribute("heading", "Requestable environments");
        model.addAttribute("message", message);
        return "catalogue-message";
    }
}
