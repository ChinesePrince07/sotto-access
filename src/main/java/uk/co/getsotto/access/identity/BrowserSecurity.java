package uk.co.getsotto.access.identity;


import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration(proxyBeanMethods = false)
class BrowserSecurity {
    static HttpSecurity publicShell(HttpSecurity http) {
        return http.requestCache(cache -> cache.disable())
                .authorizeHttpRequests(routes -> routes.requestMatchers("/", "/css/**", "/actuator/health", "/error").permitAll()
                        .anyRequest().denyAll());
    }

    @Bean
    @ConditionalOnProperty(name = "access.sotto.enabled", havingValue = "false", matchIfMissing = true)
    SecurityFilterChain unregistered(HttpSecurity http) {
        return publicShell(http).build();
    }
}
