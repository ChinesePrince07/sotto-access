package uk.co.getsotto.access.web;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import uk.co.getsotto.access.identity.SottoIdentity;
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
    String home(@AuthenticationPrincipal SottoIdentity user, Model model) {
        model.addAttribute("registered", registered);
        if (user != null) {
            model.addAttribute("issuer", user.issuer());
            model.addAttribute("subject", user.userId());
        }
        return "home";
    }
}
