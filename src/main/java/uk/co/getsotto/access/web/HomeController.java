package uk.co.getsotto.access.web;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
class HomeController {
    private final boolean registered;

    HomeController(@Value("${access.sotto.enabled:false}") boolean registered) {
        this.registered = registered;
    }

    @GetMapping("/")
    String home(@AuthenticationPrincipal OidcUser user, Model model) {
        model.addAttribute("registered", registered);
        if (user != null) {
            model.addAttribute("issuer", user.getIssuer().toString());
            model.addAttribute("subject", user.getSubject());
        }
        return "home";
    }
}
