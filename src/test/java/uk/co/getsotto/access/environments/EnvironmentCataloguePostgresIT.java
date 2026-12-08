package uk.co.getsotto.access.environments;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.postgresql.PostgreSQLContainer;
import uk.co.getsotto.access.identity.SottoIdentity;
import uk.co.getsotto.access.organisations.OrganisationConnections;
import uk.co.getsotto.access.sotto.ConnectionApi;
import uk.co.getsotto.access.sotto.SottoClient;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class EnvironmentCataloguePostgresIT {
    @Test
    void scopesLabelsAndKeepsConcurrentPublicationIdempotent() throws Exception {
        try (var pg = new PostgreSQLContainer("postgres@sha256:07abc3f43c9395b0bdbbab36bc25ddb0e8d83cd4fcafb5fb7d6abe14ff156dd8")) {
            pg.start();
            var source = new DriverManagerDataSource(pg.getJdbcUrl(), pg.getUsername(), pg.getPassword());
            Flyway.configure().dataSource(source).defaultSchema("access").load().migrate();
            source.setSchema("access");
            var db = new JdbcTemplate(source);
            var tx = new TransactionTemplate(new DataSourceTransactionManager(source));
            var alice = new SottoIdentity("https://sotto.test:8443/integrations/access/oidc", "alice");
            var connections = mock(OrganisationConnections.class, withSettings().useConstructor(alice.issuer(), db, tx, null, null, false));
            doCallRealMethod().when(connections).lockActive(any());
            var catalogue = new EnvironmentCatalogue(connections, db, tx);
            var member = authorised(db, connections, alice, "team");
            when(member.ownsEnvironment("env")).thenReturn(true);
            try (var pool = Executors.newFixedThreadPool(2)) {
                Callable<String> publishId = () -> catalogue.publish(alice, "team", "env", "Payments staging");
                Callable<String> publishLink = () -> catalogue.publish(alice, "team",
                        "https://sotto.test:8443/app/orgs/team/environments/env", "Payments staging");
                for (var result : pool.invokeAll(List.of(publishId, publishLink))) {
                    assertThat(result.get()).isEqualTo("env");
                }
            }
            assertThat(db.queryForObject("SELECT count(*) FROM environment_publications", Integer.class)).isOne();
            assertThatThrownBy(() -> catalogue.publish(alice, "team", "env", "Different label"))
                    .isInstanceOfSatisfying(EnvironmentCatalogue.AlreadyPublished.class,
                            conflict -> assertThat(conflict.currentLabel).isEqualTo("Payments staging"));
            assertThat(catalogue.publish(alice, "team", "env", "Payments staging")).isEqualTo("env");
            assertThatThrownBy(() -> catalogue.publish(alice, "team", "missing", "Other"))
                    .isInstanceOf(EnvironmentCatalogue.Missing.class);
            for (String invalid : List.of(" ", "\u00a0", "multi\nline", "x".repeat(121))) {
                assertThatThrownBy(() -> catalogue.publish(alice, "team", "env", invalid))
                        .isInstanceOf(EnvironmentCatalogue.InvalidInput.class);
            }
            for (var tenant : List.of(new SottoIdentity(alice.issuer(), "bob"), new SottoIdentity("other-issuer", "alice"))) {
                String org = tenant.issuer().equals(alice.issuer()) ? "other-team" : "team";
                var other = authorised(db, connections, tenant, org);
                when(other.ownsEnvironment("env")).thenReturn(true);
                assertThat(catalogue.list(tenant, org, 1).entries()).isEmpty();
                catalogue.publish(tenant, org, "env", "Their own label");
            }

            when(member.role()).thenReturn(ConnectionApi.Role.MEMBER);
            assertThat(catalogue.list(alice, "team", 1).entries()).containsExactly(new EnvironmentCatalogue.Environment("env", "Payments staging"));
            assertThat(catalogue.list(alice, "team", 1).canPublish()).isFalse();
            assertThatThrownBy(() -> catalogue.publish(alice, "team", "env", "New")).isInstanceOf(AccessDeniedException.class);
            when(member.ownsEnvironment("env")).thenReturn(false);
            assertThat(catalogue.list(alice, "team", 1).entries()).isEmpty();
            when(member.ownsEnvironment("env")).thenThrow(mock(SottoClient.Failure.class));
            assertThatThrownBy(() -> catalogue.list(alice, "team", 1)).isInstanceOf(SottoClient.Failure.class);

            doAnswer(call -> {
                // The worker commits after the label was read, while an ownership response is in flight.
                db.update("""
                        UPDATE organisation_connections SET purge_confirmed = true, active_attempt = NULL, connection_id = NULL,
                            credential = NULL, key_id = NULL WHERE issuer = ? AND org_id = 'team'
                        """, alice.issuer());
                return true;
            }).when(member).ownsEnvironment("env");
            assertThatThrownBy(() -> catalogue.list(alice, "team", 1)).isInstanceOf(OrganisationConnections.MetadataUnavailable.class);
        }
    }

    private ConnectionApi.Membership authorised(JdbcTemplate db, OrganisationConnections connections, SottoIdentity actor,
            String org) {
        var scope = mock(ConnectionApi.Membership.class);
        when(scope.role()).thenReturn(ConnectionApi.Role.ADMIN);
        UUID attempt = UUID.randomUUID();
        db.update("""
                INSERT INTO organisation_connections (issuer, org_id, connection_id, active_attempt, key_id, credential)
                VALUES (?, ?, ?, ?, 'fixture', decode('00', 'hex'))
                """, actor.issuer(), org, UUID.randomUUID(), attempt);
        when(connections.requireMember(org, actor)).thenReturn(new OrganisationConnections.Member(actor.issuer(), org, attempt, scope));
        return scope;
    }
}
