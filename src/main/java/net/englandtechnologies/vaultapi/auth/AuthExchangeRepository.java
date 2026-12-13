package net.englandtechnologies.vaultapi.auth;

import org.springframework.jdbc.core.SqlParameterValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.sql.Types;
import java.time.LocalDateTime;

/**
 * The {@code auth_exchanges} table: the single-use challenges of the v2 protocol. Only the SHA-256 of a challenge is
 * stored, and a row can be consumed exactly once, atomically, which is what makes a captured signature useless.
 */
@Repository
public class AuthExchangeRepository {

    private final JdbcClient jdbc;

    public AuthExchangeRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * @param usernameHash keyed hash of the canonical username the challenge was handed out for
     * @param userId       the account, or null when there is none (an unknown name gets a challenge too)
     */
    public void insert(byte[] challengeHash, ExchangePurpose purpose, byte[] usernameHash, String userId,
                       LocalDateTime now, LocalDateTime expiresAt) {
        jdbc.sql("INSERT INTO auth_exchanges (challenge_hash, purpose, username_hash, user_id, created_at, expires_at) "
                        + "VALUES (?, ?, ?, ?, ?, ?)")
                .param(challengeHash)
                .param(purpose.name())
                .param(usernameHash)
                .param(userId == null ? new SqlParameterValue(Types.VARCHAR, null) : userId)
                .param(now)
                .param(expiresAt)
                .update();
    }

    /**
     * Uses a challenge up, if it exists, is for this purpose and this name, has not been used and has not expired. One
     * statement, so two requests with the same challenge at the same moment cannot both succeed.
     *
     * @return true if this call was the one that consumed it
     */
    public boolean consume(byte[] challengeHash, ExchangePurpose purpose, byte[] usernameHash, LocalDateTime now) {
        return jdbc.sql("UPDATE auth_exchanges SET consumed_at = ? WHERE challenge_hash = ? AND purpose = ? "
                        + "AND username_hash = ? AND consumed_at IS NULL AND expires_at > ?")
                .param(now)
                .param(challengeHash)
                .param(purpose.name())
                .param(usernameHash)
                .param(now)
                .update() == 1;
    }

    /**
     * @return how many rows were removed
     */
    public int purgeExpiredBefore(LocalDateTime cutoff) {
        return jdbc.sql("DELETE FROM auth_exchanges WHERE expires_at < ?").param(cutoff).update();
    }
}
