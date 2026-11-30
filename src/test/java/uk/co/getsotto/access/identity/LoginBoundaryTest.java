package uk.co.getsotto.access.identity;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

class LoginBoundaryTest {
    private static final String QUEUE = "/orgs/team/reviews";

    @Test
    void carriesOnlyTheQueuePageIntoSignIn() throws Exception {
        var request = new MockHttpServletRequest("GET", QUEUE);
        request.addParameter("page", "2");
        request.addParameter("filter", "old");
        var response = new MockHttpServletResponse();
        LoginBoundary.startSignIn(request, response);
        assertThat(URLDecoder.decode(response.getRedirectedUrl(), StandardCharsets.UTF_8))
                .isEqualTo("/oauth2/authorization/sotto?returnTo=" + QUEUE + "?page=2");

        assertThat(LoginBoundary.allowed(QUEUE + "?page=02")).isTrue();
        assertThat(LoginBoundary.allowed(QUEUE + "?page=" + Integer.MAX_VALUE)).isTrue();
        for (String target : List.of(QUEUE + "?page=2147483648", QUEUE + "?page=2&filter=old",
                "/orgs/team/connection?page=2", "/orgs/team/environments/reviews?page=2")) {
            assertThat(LoginBoundary.allowed(target)).as(target).isFalse();
        }
    }

    @Test
    void refusesAnInvalidOrAmbiguousQueuePageBeforeStartingSignIn() throws Exception {
        for (String[] pages : List.of(new String[]{"0"}, new String[]{"2147483648"}, new String[]{"two"}, new String[]{"1", "2"})) {
            var request = new MockHttpServletRequest("GET", QUEUE);
            request.addParameter("page", pages);
            var response = new MockHttpServletResponse();
            LoginBoundary.startSignIn(request, response);
            assertThat(response.getStatus()).isEqualTo(400);
            assertThat(response.getRedirectedUrl()).isNull();
        }
    }
}
