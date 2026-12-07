package uk.co.getsotto.access.environments;

import java.util.Map;
import uk.co.getsotto.access.identity.SottoIdentity;
import uk.co.getsotto.access.sotto.SottoClient.Failure;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public final class CatalogueViewFixture {
    private CatalogueViewFixture() {}

    public static Object controller(SottoIdentity member, String org, Map<Integer, EnvironmentCatalogue.Page> pages)
            throws Failure {
        var catalogue = mock(EnvironmentCatalogue.class);
        for (var entry : pages.entrySet()) {
            when(catalogue.list(member, org, entry.getKey())).thenReturn(entry.getValue());
        }
        return new CatalogueController(catalogue);
    }
}
