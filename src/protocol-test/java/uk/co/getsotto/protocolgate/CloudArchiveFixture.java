package uk.co.getsotto.protocolgate;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.testcontainers.postgresql.PostgreSQLContainer;

import static org.assertj.core.api.Assertions.assertThat;

final class CloudArchiveFixture {
    private static final DateTimeFormatter DUMP_NAME = DateTimeFormatter.ofPattern("uuuuMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);

    static void restore(PostgreSQLContainer pg, Path directory) throws Exception {
        Path fixture = Files.createDirectory(directory.resolve("cloud-archive"));
        Path archive = fixture.resolve("access.dump");
        pg.copyFileFromContainer("/tmp/access.dump", archive.toString());
        Path commands = Path.of("src/protocol-test/fixtures/cloud-restore-command").toAbsolutePath();
        for (String command : List.of("gcloud", "pg_restore", "psql")) {
            Files.createSymbolicLink(fixture.resolve(command), commands);
        }
        var now = Instant.now();
        String uri = "gs://fixture/access/" + DUMP_NAME.format(now) + ".dump";
        String metadata = ProtocolFixture.JSON.writeValueAsString(Map.of("timeCreated", now.toString(), "generation", "123"));
        Path log = fixture.resolve("restore.log");
        var builder = new ProcessBuilder("scripts/restore-cloud-access-backup", uri)
                .redirectErrorStream(true).redirectOutput(log.toFile());
        var env = builder.environment();
        env.put("PATH", fixture + ":" + env.get("PATH"));
        env.put("RESTORE_FIXTURE_CONTAINER", pg.getContainerId());
        env.put("RESTORE_FIXTURE_ARCHIVE", archive.toString());
        env.put("RESTORE_FIXTURE_URI", uri);
        env.put("RESTORE_FIXTURE_METADATA", metadata);
        env.put("PGUSER", "sotto_access");
        env.put("PGDATABASE", "recovered");

        var process = builder.start();
        try {
            assertThat(process.waitFor(45, TimeUnit.SECONDS)).as("Cloud archive restore finished").isTrue();
            assertThat(process.exitValue()).as("Cloud archive restore output: %s", Files.readString(log)).isZero();
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }
}
