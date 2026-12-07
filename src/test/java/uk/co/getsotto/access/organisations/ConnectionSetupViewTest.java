package uk.co.getsotto.access.organisations;

import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.CannotCreateTransactionException;
import org.thymeleaf.spring6.SpringTemplateEngine;
import org.thymeleaf.spring6.view.ThymeleafViewResolver;
import org.thymeleaf.templateresolver.ClassLoaderTemplateResolver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ConnectionSetupViewTest {
    @ParameterizedTest
    @MethodSource("storageFailures")
    void showsRecoveryGuidanceWhenSetupCannotSaveAnAttempt(RuntimeException failure) throws Exception {
        var connections = mock(OrganisationConnections.class);
        var code = "one-time-fixture-code";
        when(connections.stage(code)).thenThrow(failure);
        var templates = new ClassLoaderTemplateResolver();
        templates.setPrefix("templates/");
        templates.setSuffix(".html");
        var engine = new SpringTemplateEngine();
        engine.setTemplateResolver(templates);
        var views = new ThymeleafViewResolver();
        views.setTemplateEngine(engine);
        var mvc = MockMvcBuilders.standaloneSetup(new ConnectionController(connections))
                .setViewResolvers(views).build();
        views.setApplicationContext(mvc.getDispatcherServlet().getWebApplicationContext());

        var html = mvc.perform(post("/access/setup").contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("code", code))
                .andExpect(status().isServiceUnavailable())
                .andExpect(header().doesNotExist("Location"))
                .andReturn().getResponse().getContentAsString();

        assertThat(html).contains("The connection is temporarily unavailable.",
                "Open the setup link from Sotto again. If it has expired, start a fresh setup there.")
                .doesNotContain("Retry setup", code, failure.getMessage());
        verify(connections).stage(code);
        verifyNoMoreInteractions(connections);
    }

    private static Stream<RuntimeException> storageFailures() {
        return Stream.of(new DataAccessResourceFailureException("fixture write failure"),
                new CannotCreateTransactionException("fixture transaction failure"));
    }
}
