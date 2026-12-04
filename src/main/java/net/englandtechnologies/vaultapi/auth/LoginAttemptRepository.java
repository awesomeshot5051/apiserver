package net.englandtechnologies.vaultapi.auth;

import org.springframework.jdbc.core.SqlParameterValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.sql.Types;
import java.time.LocalDateTime;

/**
 * The login_attempts audit table. install_id stays NULL until install-key signing exists.
 */
@Repository
public class LoginAttemptRepository {

    private final JdbcClient jdbc;

    public LoginAttemptRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * @param usernameHash keyed hash of the canonical username (never the name itself)
     * @param userId       the account, or null if there is none
     */
    public void insert(byte[] usernameHash, String userId, String sourceIp, AttemptOutcome outcome, LocalDateTime now) {
        jdbc.sql("INSERT INTO login_attempts (attempted_at, username_hash, user_id, source_ip, outcome) "
                        + "VALUES (?, ?, ?, ?, ?)")
                .param(now)
                .param(usernameHash)
                .param(userId == null ? new SqlParameterValue(Types.VARCHAR, null) : userId)
                .param(sourceIp)
                .param(outcome.name())
                .update();
    }

    public int purgeOlderThan(LocalDateTime cutoff) {
        return jdbc.sql("DELETE FROM login_attempts WHERE attempted_at < ?")
                .param(cutoff)
                .update();
    }
}
