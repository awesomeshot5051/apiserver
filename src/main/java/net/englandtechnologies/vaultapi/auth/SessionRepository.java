package net.englandtechnologies.vaultapi.auth;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Optional;

/**
 * The sessions table. Rows are keyed by the SHA-256 of the session token, so a copy of the
 * database does not contain any usable token.
 */
@Repository
public class SessionRepository {

    /**
     * @param userId             owner of the session
     * @param absoluteExpiresAt  hard end of the session (UTC)
     * @param impersonatorId     the SuperAdmin who started this session with switch user, or null
     * @param installId          the thumbprint of the install key the session is bound to, or null if it is not bound
     */
    public record ActiveSession(String userId, LocalDateTime absoluteExpiresAt, String impersonatorId, String installId) {
    }

    private final JdbcClient jdbc;

    public SessionRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * The only way to create a session. The install key is a required argument (null means "not bound") so no code path can
     * create a session and forget about binding: whoever calls this has to decide.
     *
     * @param impersonatorId the SuperAdmin behind a switch-user session, or null for a normal one
     * @param installId      the thumbprint of the install key the session is bound to, or null for an unbound session
     */
    public void insert(byte[] tokenHash, String userId, LocalDateTime now, LocalDateTime idleExpiresAt,
                       LocalDateTime absoluteExpiresAt, String sourceIp, String impersonatorId, String installId) {
        jdbc.sql("INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, idle_expires_at, "
                        + "absolute_expires_at, source_ip, impersonator_id, install_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .param(tokenHash)
                .param(userId)
                .param(now)
                .param(now)
                .param(idleExpiresAt)
                .param(absoluteExpiresAt)
                .param(sourceIp)
                .param(impersonatorId == null ? new org.springframework.jdbc.core.SqlParameterValue(java.sql.Types.VARCHAR, null) : impersonatorId)
                .param(installId == null ? new org.springframework.jdbc.core.SqlParameterValue(java.sql.Types.VARCHAR, null) : installId)
                .update();
    }

    /**
     * @return the session if it exists, is not revoked, and has not passed its idle or absolute end
     */
    public Optional<ActiveSession> findActive(byte[] tokenHash, LocalDateTime now) {
        return jdbc.sql("SELECT user_id, absolute_expires_at, impersonator_id, install_id FROM sessions WHERE token_hash = ? "
                        + "AND revoked_at IS NULL AND idle_expires_at > ? AND absolute_expires_at > ?")
                .param(tokenHash)
                .param(now)
                .param(now)
                .query((rs, n) -> new ActiveSession(rs.getString("user_id"),
                        rs.getObject("absolute_expires_at", LocalDateTime.class), rs.getString("impersonator_id"),
                        rs.getString("install_id")))
                .optional();
    }

    public void touch(byte[] tokenHash, LocalDateTime now, LocalDateTime newIdleExpiresAt) {
        jdbc.sql("UPDATE sessions SET last_seen_at = ?, idle_expires_at = ? WHERE token_hash = ? AND revoked_at IS NULL")
                .param(now)
                .param(newIdleExpiresAt)
                .param(tokenHash)
                .update();
    }

    public void revoke(byte[] tokenHash, LocalDateTime now) {
        jdbc.sql("UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL")
                .param(now)
                .param(tokenHash)
                .update();
    }

    /**
     * Revokes every session of a user except one (used after a password change, so a stolen
     * session cannot outlive it).
     */
    public void revokeAllExcept(String userId, byte[] keepTokenHash, LocalDateTime now) {
        jdbc.sql("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND token_hash <> ? AND revoked_at IS NULL")
                .param(now)
                .param(userId)
                .param(keepTokenHash)
                .update();
    }

    /**
     * Deletes sessions that ended before the cutoff.
     *
     * @return the number of rows removed
     */
    public int purgeEndedBefore(LocalDateTime cutoff) {
        return jdbc.sql("DELETE FROM sessions WHERE absolute_expires_at < ? OR idle_expires_at < ? "
                        + "OR (revoked_at IS NOT NULL AND revoked_at < ?)")
                .param(cutoff)
                .param(cutoff)
                .param(cutoff)
                .update();
    }
}
