package uk.co.getsotto.access.requests;

import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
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
class AccessRequests {
    private final OrganisationConnections connections;
    private final JdbcTemplate db;
    private final TransactionTemplate transaction;

    AccessRequests(OrganisationConnections connections, JdbcTemplate db, TransactionTemplate transaction) {
        this.connections = connections;
        this.db = db;
        this.transaction = transaction;
    }

    record Open(UUID id, String state) {}
    record Page(String label, Open open, boolean grantPresent, boolean reviewerAvailable, boolean canManageMembers,
                URI environmentUrl, URI membersUrl, String problem) {
        public boolean canSubmit() { return open == null && !grantPresent && reviewerAvailable; }
    }
    record Request(String label, String requester, String reason, String state) {}
    record Event(String state, String actor, Instant at) {}
    record Detail(Request request, List<Event> history) {}
    static final class Missing extends RuntimeException {}

    Page inspect(SottoIdentity actor, String org, String env) throws Failure {
        return intake(actor, org, env, false, null);
    }

    Page submit(SottoIdentity actor, String org, String env, String reason) throws Failure {
        return intake(actor, org, env, true, reason);
    }

    private Page intake(SottoIdentity actor, String org, String env, boolean submit, String reason) throws Failure {
        Member member = connections.requireMember(org, actor);
        if (!ConnectionApi.identifier(env)) throw new Missing();
        var facts = member.scope().readiness(env).orElseThrow(Missing::new);
        if (!facts.member()) throw new AccessDeniedException("Current membership required");
        URI organisation = URI.create(member.issuer()).resolve("/app/orgs/" + org + "/");

        // Finish the network checks before locking either the publication or the connection.
        return transaction.execute(tx -> {
            String label = db.query("""
                    SELECT p.label FROM environment_publications p JOIN organisation_connections c USING (issuer, org_id)
                    WHERE p.issuer = ? AND p.org_id = ? AND p.env_id = ? AND p.published AND c.active_attempt = ?
                    FOR SHARE OF p, c
                    """, rs -> rs.next() ? rs.getString(1) : null, member.issuer(), org, env, member.activeAttempt());
            if (label == null) throw new Missing();
            Open open = open(member, env, actor.userId());
            String problem = null;
            if (submit && open == null && !facts.grantPresent() && facts.reviewerAvailable()) {
                if (validReason(reason)) {
                    // A concurrent winner may already have closed by the time we can see it.
                    do {
                        open = insert(member, env, actor.userId(), label, reason);
                    } while (open == null);
                } else {
                    problem = "Use up to 500 characters of plain text for the reason.";
                }
            }
            return new Page(label, open, facts.grantPresent(), facts.reviewerAvailable(), member.scope().role().isAdminOrOwner(),
                    organisation.resolve("environments/" + env), organisation.resolve("members"), problem);
        });
    }

    private static boolean validReason(String reason) {
        return reason == null || (reason.codePointCount(0, reason.length()) <= 500 && reason.codePoints().noneMatch(
                c -> Character.isISOControl(c) && c != '\n' && c != '\r' && c != '\t'));
    }

    private Open open(Member member, String env, String user) {
        return db.query("""
                SELECT id, state FROM access_requests WHERE issuer = ? AND org_id = ? AND env_id = ?
                AND requester_id = ? AND state IN ('Pending', 'Approved') FOR SHARE
                """, rs -> rs.next() ? new Open(rs.getObject(1, UUID.class), rs.getString(2)) : null,
                member.issuer(), member.org(), env, user);
    }

    private Open insert(Member member, String env, String user, String label, String reason) {
        UUID id = UUID.randomUUID();
        int added = db.update("""
                INSERT INTO access_requests (id, issuer, org_id, env_id, requester_id, label, reason, state)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'Pending') ON CONFLICT (issuer, org_id, env_id, requester_id)
                WHERE state IN ('Pending', 'Approved') DO NOTHING
                """, id, member.issuer(), member.org(), env, user, label, reason == null || reason.isBlank() ? null : reason.strip());
        if (added == 0) {
            // A new statement sees the concurrent winner after its transaction commits.
            return open(member, env, user);
        }
        db.update("INSERT INTO request_history (request_id, state, actor_id) VALUES (?, 'Pending', ?)", id, user);
        return new Open(id, "Pending");
    }

    Detail detail(SottoIdentity actor, UUID id) {
        String org = db.query("SELECT org_id FROM access_requests WHERE issuer = ? AND id = ?",
                rs -> rs.next() ? rs.getString(1) : null, actor.issuer(), id);
        if (org == null) throw new Missing();
        Member member;
        try {
            member = connections.requireMember(org, actor);
        } catch (AccessDeniedException denied) {
            throw new Missing();
        }
        return transaction.execute(tx -> {
            Request request = db.query("""
                    SELECT r.label, r.requester_id, r.reason, r.state FROM access_requests r
                    JOIN organisation_connections c USING (issuer, org_id)
                    WHERE r.issuer = ? AND r.org_id = ? AND r.id = ? AND c.active_attempt = ?
                    AND (r.requester_id = ? OR ?) FOR SHARE OF r, c
                    """, rs -> rs.next() ? new Request(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4)) : null,
                    member.issuer(), org, id, member.activeAttempt(), actor.userId(), member.scope().role().isAdminOrOwner());
            if (request == null) throw new Missing();
            var history = db.query("SELECT state, actor_id, recorded_at FROM request_history WHERE request_id = ? ORDER BY id",
                    (rs, i) -> new Event(rs.getString(1), rs.getString(2), rs.getTimestamp(3).toInstant()), id);
            return new Detail(request, history);
        });
    }
}
