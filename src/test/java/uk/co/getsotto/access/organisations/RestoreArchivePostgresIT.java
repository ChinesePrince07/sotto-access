package uk.co.getsotto.access.organisations;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;

import static org.assertj.core.api.Assertions.assertThat;

class RestoreArchivePostgresIT {
    @Test
    void failedImportRollsBackAndAnOlderArchiveStaysGuardedThroughMigration() throws Exception {
        try (var pg = new PostgreSQLContainer("postgres@sha256:07abc3f43c9395b0bdbbab36bc25ddb0e8d83cd4fcafb5fb7d6abe14ff156dd8")
                .withCopyFileToContainer(MountableFile.forHostPath("scripts/restore-access-backup", 0755), "/tmp/restore-access-backup")) {
            pg.start();
            var source = new DriverManagerDataSource(pg.getJdbcUrl(), pg.getUsername(), pg.getPassword());
            var target = new DriverManagerDataSource("jdbc:postgresql://" + pg.getHost() + ":" + pg.getMappedPort(5432) + "/recovered",
                    pg.getUsername(), pg.getPassword());
            new JdbcTemplate(source).execute("CREATE DATABASE recovered");
            var recovered = new JdbcTemplate(target);
            recovered.execute("CREATE SCHEMA access");
            Flyway.configure().defaultSchema("access").dataSource(source).target("1").load().migrate();
            // The archive imports successfully but has no organisation table to arm.
            dump(pg);
            var rejected = pg.execInContainer("env", "PGUSER=" + pg.getUsername(), "PGDATABASE=recovered", "/tmp/restore-access-backup", "/tmp/backup");
            assertThat(rejected.getExitCode()).isNotZero();
            assertThat(rejected.getStderr()).contains("organisation_connections");
            assertThat(recovered.queryForObject("SELECT to_regclass('access.flyway_schema_history') IS NULL", Boolean.class)).isTrue();

            Flyway.configure().defaultSchema("access").dataSource(source).target("8").load().migrate();
            new JdbcTemplate(source).update("INSERT INTO access.organisation_connections (issuer, org_id) VALUES ('old', 'team')");
            dump(pg);
            var restored = pg.execInContainer("env", "PGUSER=" + pg.getUsername(), "PGDATABASE=recovered", "/tmp/restore-access-backup", "/tmp/backup");
            assertThat(restored.getExitCode()).as(restored.getStderr()).isZero();
            Flyway.configure().defaultSchema("access").dataSource(target).load().migrate();
            assertThat(recovered.queryForObject("SELECT restore_check_at IS NOT NULL FROM access.organisation_connections", Boolean.class)).isTrue();
            assertThat(recovered.queryForObject("SELECT count(*) FROM access.available_organisation_connections", Integer.class)).isZero();
        }
    }

    private static void dump(PostgreSQLContainer pg) throws Exception {
        var result = pg.execInContainer("pg_dump", "-U", pg.getUsername(), "-d", pg.getDatabaseName(), "-Fc", "-n", "access", "-f", "/tmp/backup");
        assertThat(result.getExitCode()).as(result.getStderr()).isZero();
    }
}
