package uk.co.getsotto.protocolgate;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import static org.awaitility.Awaitility.await;
import static uk.co.getsotto.protocolgate.BrowserExchange.request;
import static uk.co.getsotto.protocolgate.ConnectedFixture.SOTTO;

record CloudIssuerFixture(Path fixture, JdbcTemplate database) {
    static CloudIssuerFixture load() throws Exception {
        Path fixture = Path.of(System.getProperty("sotto.protocol.cloud-fixture"));
        URI url = URI.create(Files.readString(fixture.resolve("cloud-db")));
        String[] auth = url.getUserInfo().split(":", 2);
        return new CloudIssuerFixture(fixture, new JdbcTemplate(new DriverManagerDataSource(
                "jdbc:postgresql://" + url.getHost() + ":" + url.getPort() + url.getPath(), auth[0], auth[1])));
    }

    void awaitCloud(HttpClient api) {
        await().ignoreExceptions().atMost(Duration.ofSeconds(45)).until(() -> {
            var result = request(api, SOTTO.resolve("/server/info"), null);
            return result.statusCode() == 200
                    && ProtocolFixture.JSON.readTree(result.body()).path("deployment_mode").asString("").equals("cloud");
        });
    }

    void configure(String organisations) throws Exception {
        Path update = Files.writeString(fixture.resolve("next-admission"), organisations);
        Files.move(update, fixture.resolve("cloud-requested"), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    void seedPaid(String user) {
        database.update("""
                INSERT INTO cloud_coverage_revisions
                    (beneficiary_id, revision, operation_id, evidence_reference, status, fact_count)
                VALUES (?, 1, 'fixture', 'fixture', 'complete', 1)
                """, user);
        database.update("INSERT INTO cloud_coverage_heads (beneficiary_id, current_revision) VALUES (?, 1)", user);
        database.update("""
                INSERT INTO cloud_coverage_revision_facts
                    (beneficiary_id, revision, coverage_id, source_id, starts_at, paid_until)
                VALUES (?, 1, 'fixture', 'fixture', extract(epoch FROM now() - interval '100 days')::bigint,
                        extract(epoch FROM now() + interval '1 day')::bigint)
                """, user);
    }

    void setCoverageEnd(String user, int daysAgo) {
        database.update("""
                UPDATE cloud_coverage_revision_facts
                SET paid_until = extract(epoch FROM now() - (? * interval '1 day'))::bigint
                WHERE beneficiary_id = ?
                """, daysAgo, user);
    }
}
