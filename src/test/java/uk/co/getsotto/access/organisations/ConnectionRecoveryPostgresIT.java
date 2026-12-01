package uk.co.getsotto.access.organisations;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.KeyGenerator;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.postgresql.PostgreSQLContainer;
import uk.co.getsotto.access.identity.SottoIdentity;
import uk.co.getsotto.access.sotto.ConnectionApi;
import uk.co.getsotto.access.sotto.SottoClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;
import static uk.co.getsotto.access.organisations.OrganisationConnections.State.*;

class ConnectionRecoveryPostgresIT {
    @Test
    void keepsEncryptedAttemptsAndActiveCredentialsThroughUncertainty(@TempDir Path directory) throws Exception {
        String issuer = "https://sotto.test/integrations/access/oidc";
        var api = mock(ConnectionApi.class);
        var stage = new ConnectionApi.Stage("team", UUID.randomUUID(), "fixture-secret");
        var actor = new SottoIdentity(issuer, "alice");
        var unavailable = mock(SottoClient.Failure.class);
        when(unavailable.kind()).thenReturn(SottoClient.Kind.UNAVAILABLE);
        when(api.redeem("code")).thenReturn(stage);
        when(api.confirm(stage.attempt(), stage.token())).thenThrow(unavailable).thenReturn(UUID.randomUUID());
        when(api.lifecycle(stage.org())).thenReturn(ConnectionApi.Lifecycle.CONNECTED);
        when(api.membership(stage.org(), stage.token(), actor.userId()))
                .thenReturn(java.util.Optional.of(mock(ConnectionApi.Membership.class)));

        try (var pg = new PostgreSQLContainer("postgres@sha256:07abc3f43c9395b0bdbbab36bc25ddb0e8d83cd4fcafb5fb7d6abe14ff156dd8")) {
            pg.start();
            var source = new DriverManagerDataSource(pg.getJdbcUrl(), pg.getUsername(), pg.getPassword());
            Flyway.configure().dataSource(source).defaultSchema("access").load().migrate();
            source.setSchema("access");
            var db = new JdbcTemplate(source);
            var tx = new TransactionTemplate(new DataSourceTransactionManager(source));
            var generator = KeyGenerator.getInstance("AES");
            generator.init(256);
            Path file = directory.resolve("keys");
            Files.writeString(file, "current=active\nactive=" + Base64.getEncoder().encodeToString(generator.generateKey().getEncoded()));
            var keys = new CredentialKeys(file);
            var service = new OrganisationConnections(issuer, db, tx, keys, api, false);
            var attempt = service.stage("code");
            var purges = new OrganisationPurge(issuer, db, tx, api);
            purges.checkDue();
            verify(api, never()).lifecycle(stage.org());
            assertThat(service.resume(attempt)).isEqualTo(UNAVAILABLE);
            purges.checkDue();
            verify(api).lifecycle(stage.org());
            assertThat(db.queryForObject("SELECT active_attempt FROM organisation_connections", UUID.class)).isNull();
            byte[] encrypted = db.queryForObject("SELECT credential FROM connection_attempts", byte[].class);
            assertThat(new String(encrypted, StandardCharsets.ISO_8859_1)).doesNotContain(stage.token());
            assertThat(db.queryForObject("SELECT verified FROM connection_attempts", Boolean.class)).isTrue();

            var restarted = new OrganisationConnections(issuer, db, tx, keys, api, false);
            assertThat(restarted.resume(attempt)).isEqualTo(ACTIVE);
            verify(api, times(1)).verify(stage.attempt(), stage.token());
            assertThat(restarted.forMember(stage.org(), actor)).isEqualTo(ACTIVE);
            assertThat(db.queryForObject("SELECT credential FROM organisation_connections", byte[].class)).isEqualTo(encrypted);

            Files.writeString(file, "current=active\nactive=" + Base64.getEncoder().encodeToString(generator.generateKey().getEncoded()));
            var wrongKey = new OrganisationConnections(issuer, db, tx, new CredentialKeys(file), api, false);
            assertThat(wrongKey.forMember(stage.org(), actor)).isEqualTo(UNAVAILABLE);
            when(api.lifecycle(stage.org())).thenThrow(unavailable).thenReturn(ConnectionApi.Lifecycle.DISCONNECTED);
            assertThat(restarted.forMember(stage.org(), actor)).isEqualTo(UNAVAILABLE);
            assertThat(db.queryForObject("SELECT active_attempt FROM organisation_connections", UUID.class)).isEqualTo(attempt.id());
            assertThat(restarted.forMember(stage.org(), actor)).isEqualTo(FORBIDDEN);
            assertThat(db.queryForObject("SELECT credential FROM organisation_connections", byte[].class)).isNull();
            assertThat(restarted.resume(attempt)).isEqualTo(PAUSED);
            when(api.lifecycle(stage.org())).thenReturn(ConnectionApi.Lifecycle.PURGED);
            assertThat(restarted.forMember(stage.org(), actor)).isEqualTo(FORBIDDEN);
        }
    }
}
