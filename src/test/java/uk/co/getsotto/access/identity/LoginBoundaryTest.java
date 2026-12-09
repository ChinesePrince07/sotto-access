package uk.co.getsotto.access.identity;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

class LoginBoundaryTest {
    private static final String QUEUE = "/orgs/team/reviews";
    private static final String AWAITING_GRANT = QUEUE + "/awaiting-grant";
    private static final String NEXT_REVIEW = QUEUE + "/next";
    private static final String CATALOGUE = "/orgs/team/environments";
    private static final String ENVIRONMENT = CATALOGUE + "/staging";
    private static final String UNPUBLICATION = ENVIRONMENT + "/unpublish";
    private static final String EDIT_LABEL = ENVIRONMENT + "/edit-label";
    private static final String REQUEST = "/requests/12345678-1234-1234-1234-123456789abc";

    @Test
    void signInCarriesTheAwaitingGrantPageOnRequestHistoryOnly() throws Exception {
        var request = new MockHttpServletRequest("GET", REQUEST);
        request.addParameter("awaitingGrantPage", "2");
        request.addParameter("filter", "old");
        var response = new MockHttpServletResponse();
        LoginBoundary.startSignIn(request, response);
        assertThat(response.getStatus()).isEqualTo(302);
        assertThat(URLDecoder.decode(response.getRedirectedUrl(), StandardCharsets.UTF_8))
                .isEqualTo("/oauth2/authorization/sotto?returnTo=" + REQUEST + "?awaitingGrantPage=2");
        assertThat(LoginBoundary.allowed(CATALOGUE + "?awaitingGrantPage=2")).isFalse();
    }

    @Test
    void signInRefusesInvalidOrAmbiguousAwaitingGrantPages() throws Exception {
        for (String[] pages : List.of(new String[]{"0"}, new String[]{"2147483648"}, new String[]{"1", "2"})) {
            var request = new MockHttpServletRequest("GET", REQUEST);
            request.addParameter("awaitingGrantPage", pages);
            var response = new MockHttpServletResponse();
            LoginBoundary.startSignIn(request, response);
            assertThat(response.getStatus()).isEqualTo(400);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {QUEUE, AWAITING_GRANT, CATALOGUE, ENVIRONMENT, UNPUBLICATION, EDIT_LABEL, REQUEST})
    void carriesOnlyThePageIntoSignIn(String path) throws Exception {
        var request = new MockHttpServletRequest("GET", path);
        request.addParameter("page", "2");
        request.addParameter("filter", "old");
        var response = new MockHttpServletResponse();
        LoginBoundary.startSignIn(request, response);
        assertThat(URLDecoder.decode(response.getRedirectedUrl(), StandardCharsets.UTF_8))
                .isEqualTo("/oauth2/authorization/sotto?returnTo=" + path + "?page=2");

        assertThat(LoginBoundary.allowed(path + "?page=2")).isTrue();
        assertThat(LoginBoundary.allowed(path + "?page=02")).isTrue();
        assertThat(LoginBoundary.allowed(path + "?page=" + Integer.MAX_VALUE)).isTrue();
        for (String target : List.of(path + "?page=2147483648", path + "?page=2&filter=old",
                "/orgs/team/connection?page=2", "/orgs/team/reviews/staging?page=2", NEXT_REVIEW + "?page=2")) {
            assertThat(LoginBoundary.allowed(target)).as(target).isFalse();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {QUEUE, AWAITING_GRANT, NEXT_REVIEW, CATALOGUE, ENVIRONMENT, UNPUBLICATION, EDIT_LABEL, REQUEST})
    void keepsTheDefaultDestinationWhenNoPageWasRequested(String path) throws Exception {
        var response = new MockHttpServletResponse();
        LoginBoundary.startSignIn(new MockHttpServletRequest("GET", path), response);
        assertThat(response.getStatus()).isEqualTo(302);
        assertThat(URLDecoder.decode(response.getRedirectedUrl(), StandardCharsets.UTF_8))
                .isEqualTo("/oauth2/authorization/sotto?returnTo=" + path);
    }

    @ParameterizedTest
    @ValueSource(strings = {QUEUE, AWAITING_GRANT, CATALOGUE, ENVIRONMENT, UNPUBLICATION, EDIT_LABEL, REQUEST})
    void refusesAnInvalidOrAmbiguousPageBeforeStartingSignIn(String path) throws Exception {
        for (String[] pages : List.of(new String[]{"0"}, new String[]{"2147483648"}, new String[]{"two"}, new String[]{"1", "2"})) {
            var request = new MockHttpServletRequest("GET", path);
            request.addParameter("page", pages);
            var response = new MockHttpServletResponse();
            LoginBoundary.startSignIn(request, response);
            assertThat(response.getStatus()).isEqualTo(400);
            assertThat(response.getRedirectedUrl()).isNull();
        }
    }
}
