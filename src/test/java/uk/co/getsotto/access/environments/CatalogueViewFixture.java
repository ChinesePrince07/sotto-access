package uk.co.getsotto.access.environments;

import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;
import uk.co.getsotto.access.identity.SottoIdentity;
import uk.co.getsotto.access.organisations.OrganisationConnections;
import uk.co.getsotto.access.sotto.SottoClient.Failure;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public final class CatalogueViewFixture {
    private CatalogueViewFixture() {}

    public static Object controller(OrganisationConnections connections, JdbcTemplate db, TransactionTemplate transaction) {
        return new CatalogueController(new EnvironmentCatalogue(connections, db, transaction));
    }

    public static Object controller(SottoIdentity member, String org, Map<Integer, EnvironmentCatalogue.Page> pages)
            throws Failure {
        return controller(member, org, pages, "");
    }

    public static Object controller(SottoIdentity member, String org, Map<Integer, EnvironmentCatalogue.Page> pages,
            String search) throws Failure {
        var catalogue = mock(EnvironmentCatalogue.class);
        for (var entry : pages.entrySet()) {
            when(catalogue.list(member, org, entry.getKey(), search)).thenReturn(entry.getValue());
        }
        when(catalogue.publish(eq(member), eq(org), anyString(), anyString())).thenAnswer(call -> call.getArgument(2));
        return new CatalogueController(catalogue);
    }
}
