package uk.co.getsotto.access.environments;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import uk.co.getsotto.access.identity.SottoIdentity;
import uk.co.getsotto.access.organisations.OrganisationConnections;
import uk.co.getsotto.access.organisations.OrganisationConnections.Member;
import uk.co.getsotto.access.sotto.ConnectionApi;
import uk.co.getsotto.access.sotto.SottoClient.Failure;

@Service
@ConditionalOnProperty(name = "access.connections.enabled", havingValue = "true")
public class EnvironmentCatalogue {
    private static final int PAGE_SIZE = 12;
    private final OrganisationConnections connections;
    private final JdbcTemplate db;

    private final TransactionTemplate transaction;

    EnvironmentCatalogue(OrganisationConnections connections, JdbcTemplate db, TransactionTemplate transaction) {
        this.connections = connections;
        this.db = db;
        this.transaction = transaction;
    }

    public record Environment(String id, String label) {}
    public record Page(List<Environment> entries, boolean canPublish, boolean hasNext, boolean reviewer) {}
    record PublishedLabel(String label, long version) {}
    static final class Missing extends RuntimeException {}
    static final class StaleEdit extends RuntimeException {
        final PublishedLabel current;

        StaleEdit(PublishedLabel current) {
            this.current = current;
        }
    }

    static final class AlreadyPublished extends RuntimeException {
        final String currentLabel;

        AlreadyPublished(String currentLabel) {
            this.currentLabel = currentLabel;
        }
    }
    enum Input { PAGE, SEARCH, ENVIRONMENT, LABEL }

    static final class InvalidInput extends RuntimeException {
        final Input input;

        InvalidInput(Input input, String message) {
            super(message);
            this.input = input;
        }
    }

    Page list(SottoIdentity actor, String org, int page, String search) throws Failure {
        Member member = connections.requireMember(org, actor);
        validatePage(page);
        if (search.indexOf(0) >= 0) throw new InvalidInput(Input.SEARCH, "Enter a valid environment search term.");
        var rows = db.query("""
                SELECT env_id, label FROM environment_publications JOIN available_organisation_connections USING (issuer, org_id)
                WHERE issuer = ? AND org_id = ? AND published AND active_attempt = ?
                    AND strpos(lower(label), lower(?)) > 0
                ORDER BY lower(label), env_id LIMIT ? OFFSET ?
                """, (rs, index) -> new Environment(rs.getString(1), rs.getString(2)),
                member.issuer(), member.org(), member.activeAttempt(), search, PAGE_SIZE + 1, (long) (page - 1) * PAGE_SIZE);
        var visible = new ArrayList<Environment>();
        for (Environment environment : rows.stream().limit(PAGE_SIZE).toList()) {
            if (member.scope().ownsEnvironment(environment.id())) visible.add(environment);
        }
        // Ownership checks can outlive a purge or rotation. Recheck the same connection after the final response.
        return transaction.execute(tx -> {
            connections.lockActive(member);
            boolean reviewer = member.scope().role().isAdminOrOwner();
            return new Page(List.copyOf(visible), !connections.cloudPolicyEnabled() && reviewer, rows.size() > PAGE_SIZE, reviewer);
        });
    }

    String publish(SottoIdentity actor, String org, String suppliedEnvironment, String suppliedLabel) throws Failure {
        Member member = publicationManager(actor, org);
        String environment = publicationEnvironment(member, suppliedEnvironment);
        String label = validateLabel(suppliedLabel);
        requireEnvironmentOwnership(member, environment);

        // Recheck and lock the local connection only for the write, after all network calls.
        // An intervening disconnect or rotation requires a fresh authorisation decision.
        transaction.executeWithoutResult(tx -> {
            connections.lockActive(member);
            int published = db.update("""
                    INSERT INTO environment_publications (issuer, org_id, env_id, label) VALUES (?, ?, ?, ?)
                    ON CONFLICT (issuer, org_id, env_id) DO UPDATE
                        SET published = true, label = excluded.label,
                            publication_version = environment_publications.publication_version + 1
                        WHERE NOT environment_publications.published
                    """, member.issuer(), member.org(), environment, label);
            if (published == 0) {
                PublishedLabel existing = find(member, environment);
                if (existing == null || !label.equals(existing.label())) {
                    throw new AlreadyPublished(existing == null ? null : existing.label());
                }
            }
        });
        return environment;
    }

    PublishedLabel labelForEdit(SottoIdentity actor, String org, String environment) throws Failure {
        Member member = publicationManager(actor, org);
        requireEnvironmentOwnership(member, environment);
        return transaction.execute(tx -> {
            connections.lockActive(member);
            return requirePublished(member, environment);
        });
    }

    void editLabel(SottoIdentity actor, String org, String environment, long version, String suppliedLabel) throws Failure {
        Member member = publicationManager(actor, org);
        requireEnvironmentOwnership(member, environment);
        String label = validateLabel(suppliedLabel);
        transaction.executeWithoutResult(tx -> {
            connections.lockActive(member);
            int updated = db.update("""
                    UPDATE environment_publications
                    SET label = ?, publication_version = publication_version + 1
                    WHERE issuer = ? AND org_id = ? AND env_id = ? AND published AND publication_version = ?
                    """, label, member.issuer(), member.org(), environment, version);
            if (updated == 0) throw new StaleEdit(requirePublished(member, environment));
        });
    }

    private Member publicationManager(SottoIdentity actor, String org) {
        if (connections.cloudPolicyEnabled()) throw new AccessDeniedException("Publishing is unavailable in the Cloud pilot");
        Member member = connections.requireMember(org, actor);
        if (!member.scope().role().isAdminOrOwner()) throw new AccessDeniedException("An admin or owner must publish environments");
        return member;
    }

    private static void requireEnvironmentOwnership(Member member, String environment) throws Failure {
        if (!ConnectionApi.identifier(environment) || !member.scope().ownsEnvironment(environment)) throw new Missing();
    }

    private static String publicationEnvironment(Member member, String supplied) {
        String input = supplied == null ? "" : supplied.strip();
        if (ConnectionApi.identifier(input)) return input;
        String id = linkedEnvironmentId(member, input);
        if (ConnectionApi.identifier(id)) return id;
        throw new InvalidInput(Input.ENVIRONMENT,
                "Enter a Sotto environment ID or a link for this organisation on the connected Sotto instance.");
    }

    private static String linkedEnvironmentId(Member member, String input) {
        URI link;
        try {
            link = URI.create(input);
        } catch (IllegalArgumentException malformed) {
            return null;
        }
        URI issuer = URI.create(member.issuer());
        if (!"https".equalsIgnoreCase(link.getScheme()) || link.getHost() == null
                || !link.getHost().equalsIgnoreCase(issuer.getHost()) || httpsPort(link) != httpsPort(issuer)
                || link.getRawUserInfo() != null) {
            return null;
        }
        String prefix = "/app/orgs/" + member.org() + "/environments/";
        String path = link.getRawPath();
        return path.startsWith(prefix) ? path.substring(prefix.length()) : null;
    }

    private static int httpsPort(URI uri) {
        return uri.getPort() < 0 ? 443 : uri.getPort();
    }

    private PublishedLabel requirePublished(Member member, String environment) {
        var publication = find(member, environment);
        if (publication == null) throw new Missing();
        return publication;
    }

    private PublishedLabel find(Member member, String environment) {
        return db.query("""
                SELECT label, publication_version FROM environment_publications
                WHERE issuer = ? AND org_id = ? AND env_id = ? AND published
                """, rs -> rs.next() ? new PublishedLabel(rs.getString(1), rs.getLong(2)) : null,
                member.issuer(), member.org(), environment);
    }

    static void validatePage(int page) {
        if (page < 1) throw new InvalidInput(Input.PAGE, "Choose a valid catalogue page.");
    }

    private static String validateLabel(String supplied) {
        String label = supplied == null ? "" : supplied.strip();
        String requirement = "Enter a display label of 1 to 120 characters on one line.";
        if (label.isEmpty() || label.codePoints().allMatch(Character::isSpaceChar)
                || supplied.codePoints().anyMatch(c -> Character.isISOControl(c) || c == 0x2028 || c == 0x2029)) {
            throw new InvalidInput(Input.LABEL, requirement);
        }
        int excess = label.codePointCount(0, label.length()) - 120;
        if (excess > 0) {
            throw new InvalidInput(Input.LABEL, "%s Remove %d character%s.".formatted(requirement, excess, excess == 1 ? "" : "s"));
        }
        return label;
    }
}
