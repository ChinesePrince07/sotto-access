package uk.co.getsotto.access.identity;


import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;

@Configuration(proxyBeanMethods = false)
class BrowserSecurity {
    static HttpSecurity publicShell(HttpSecurity http) {
        return http.headers(headers -> headers.referrerPolicy(policy -> policy.policy(ReferrerPolicy.NO_REFERRER)))
                .requestCache(cache -> cache.disable())
                .authorizeHttpRequests(routes -> routes.requestMatchers("/", "/css/**", "/actuator/health", "/error").permitAll()
                        .anyRequest().denyAll());
    }

    @Bean
    @ConditionalOnProperty(name = "access.sotto.enabled", havingValue = "false", matchIfMissing = true)
    SecurityFilterChain unregistered(HttpSecurity http) {
        return publicShell(http).build();
    }
}
