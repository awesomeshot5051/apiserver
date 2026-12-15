package net.englandtechnologies.vaultapi.mfa;

import org.springframework.jdbc.core.SqlParameterValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.support.TransactionTemplate;

import java.sql.Types;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

/**
 * Everything stored for second factors: the authenticator app, recovery codes, passkeys, the short-lived
 * challenge between the two sign-in steps, passkey ceremonies and mailed verification codes.
 * Parameterized SQL only; every timestamp comes from the application in UTC.
 */
@Repository
public class MfaRepository {

    private final JdbcClient jdbc;
    private final TransactionTemplate tx;

    public MfaRepository(JdbcClient jdbc, TransactionTemplate tx) {
        this.jdbc = jdbc;
        this.tx = tx;
    }

    // ------------------------------------------------------------------ overview

    public boolean hasSecondFactor(String userId) {
        return Boolean.TRUE.equals(jdbc.sql("SELECT EXISTS(SELECT 1 FROM user_totp WHERE user_id = ? AND confirmed_at IS NOT NULL) "
                        + "OR EXISTS(SELECT 1 FROM passkeys WHERE user_id = ?)")
                .param(userId).param(userId).query(Boolean.class).single());
    }

    // ------------------------------------------------------------------ authenticator app

    public record TotpRow(byte[] secretEnc, boolean confirmed, long lastStep) {
    }

    public Optional<TotpRow> findTotp(String userId) {
        return jdbc.sql("SELECT secret_enc, confirmed_at, last_step FROM user_totp WHERE user_id = ?")
                .param(userId)
                .query((rs, n) -> new TotpRow(rs.getBytes("secret_enc"), rs.getObject("confirmed_at") != null,
                        rs.getLong("last_step")))
                .optional();
    }

    /**
     * Stores a secret that is not active yet. An already confirmed secret is never replaced.
     */
    public void saveUnconfirmedTotp(String userId, byte[] secretEnc, LocalDateTime now) {
        jdbc.sql("INSERT INTO user_totp (user_id, secret_enc, confirmed_at, last_step, created_at) VALUES (?, ?, NULL, 0, ?) "
                        + "ON DUPLICATE KEY UPDATE secret_enc = IF(confirmed_at IS NULL, VALUES(secret_enc), secret_enc), "
                        + "created_at = IF(confirmed_at IS NULL, VALUES(created_at), created_at)")
                .param(userId).param(secretEnc).param(now).update();
    }

    /**
     * @return true if the secret was waiting for confirmation and is now active
     */
    public boolean confirmTotp(String userId, long step, LocalDateTime now) {
        return jdbc.sql("UPDATE user_totp SET confirmed_at = ?, last_step = ? WHERE user_id = ? AND confirmed_at IS NULL")
                .param(now).param(step).param(userId).update() == 1;
    }

    /**
     * Records that a step was used. Atomic, so two requests carrying the same code cannot both succeed.
     */
    public boolean advanceTotpStep(String userId, long step) {
        return jdbc.sql("UPDATE user_totp SET last_step = ? WHERE user_id = ? AND confirmed_at IS NOT NULL AND last_step < ?")
                .param(step).param(userId).param(step).update() == 1;
    }

    public void deleteTotp(String userId) {
        jdbc.sql("DELETE FROM user_totp WHERE user_id = ?").param(userId).update();
    }

    // ------------------------------------------------------------------ recovery codes

    public void replaceRecoveryCodes(String userId, List<byte[]> hashes, LocalDateTime now) {
        tx.executeWithoutResult(status -> {
            jdbc.sql("DELETE FROM recovery_codes WHERE user_id = ?").param(userId).update();
            for (byte[] hash : hashes) {
                jdbc.sql("INSERT INTO recovery_codes (user_id, code_hash, used_at, created_at) VALUES (?, ?, NULL, ?)")
                        .param(userId).param(hash).param(now).update();
            }
        });
    }

    public int unusedRecoveryCodes(String userId) {
        return jdbc.sql("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL")
                .param(userId).query(Integer.class).single();
    }

    /**
     * @return true if the code existed and had not been used; it is used up by this call
     */
    public boolean useRecoveryCode(String userId, byte[] hash, LocalDateTime now) {
        return jdbc.sql("UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL")
                .param(now).param(userId).param(hash).update() == 1;
    }

    public void deleteRecoveryCodes(String userId) {
        jdbc.sql("DELETE FROM recovery_codes WHERE user_id = ?").param(userId).update();
    }

    // ------------------------------------------------------------------ passkeys

    public record PasskeyRow(String id, String userId, byte[] credentialId, byte[] userHandle, byte[] publicKey,
                             long signCount, String name, LocalDateTime createdAt, LocalDateTime lastUsedAt) {
    }

    private static PasskeyRow passkey(java.sql.ResultSet rs) throws java.sql.SQLException {
        return new PasskeyRow(rs.getString("id"), rs.getString("user_id"), rs.getBytes("credential_id"),
                rs.getBytes("user_handle"), rs.getBytes("public_key"), rs.getLong("sign_count"), rs.getString("name"),
                rs.getObject("created_at", LocalDateTime.class), rs.getObject("last_used_at", LocalDateTime.class));
    }

    private static final String PASSKEY_COLUMNS =
            "SELECT id, user_id, credential_id, user_handle, public_key, sign_count, name, created_at, last_used_at FROM passkeys ";

    public List<PasskeyRow> passkeys(String userId) {
        return jdbc.sql(PASSKEY_COLUMNS + "WHERE user_id = ? ORDER BY created_at").param(userId)
                .query((rs, n) -> passkey(rs)).list();
    }

    public int passkeyCount(String userId) {
        return jdbc.sql("SELECT COUNT(*) FROM passkeys WHERE user_id = ?").param(userId).query(Integer.class).single();
    }

    public Optional<PasskeyRow> findPasskeyByCredential(byte[] credentialId) {
        return jdbc.sql(PASSKEY_COLUMNS + "WHERE credential_id = ?").param(credentialId)
                .query((rs, n) -> passkey(rs)).optional();
    }

    public Optional<PasskeyRow> findPasskeyByHandle(byte[] userHandle) {
        return jdbc.sql(PASSKEY_COLUMNS + "WHERE user_handle = ? LIMIT 1").param(userHandle)
                .query((rs, n) -> passkey(rs)).optional();
    }

    public void insertPasskey(PasskeyRow p) {
        jdbc.sql("INSERT INTO passkeys (id, user_id, credential_id, user_handle, public_key, sign_count, name, created_at) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
                .param(p.id()).param(p.userId()).param(p.credentialId()).param(p.userHandle()).param(p.publicKey())
                .param(p.signCount()).param(p.name()).param(p.createdAt()).update();
    }

    public void touchPasskey(byte[] credentialId, long signCount, LocalDateTime now) {
        jdbc.sql("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE credential_id = ?")
                .param(signCount).param(now).param(credentialId).update();
    }

    public void setPasskeyLogin(String userId, boolean on) {
        jdbc.sql("UPDATE users SET passkey_login = ? WHERE id = ?").param(on).param(userId).update();
    }

    public boolean deletePasskey(String userId, String passkeyId) {
        return jdbc.sql("DELETE FROM passkeys WHERE id = ? AND user_id = ?").param(passkeyId).param(userId).update() == 1;
    }

    // ------------------------------------------------------------------ challenge between the two sign-in steps

    /**
     * @param installId the thumbprint of the install key the first step was bound to, or null if it was not bound
     */
    public record Challenge(String userId, int attempts, String installId) {
    }

    public void insertChallenge(byte[] tokenHash, String userId, String ip, String installId, LocalDateTime now,
                                LocalDateTime expiresAt) {
        jdbc.sql("INSERT INTO mfa_challenges (token_hash, user_id, source_ip, install_id, attempts, created_at, expires_at) "
                        + "VALUES (?, ?, ?, ?, 0, ?, ?)")
                .param(tokenHash).param(userId).param(ip)
                .param(installId == null ? new org.springframework.jdbc.core.SqlParameterValue(java.sql.Types.VARCHAR, null) : installId)
                .param(now).param(expiresAt).update();
    }

    public Optional<Challenge> findChallenge(byte[] tokenHash, LocalDateTime now) {
        return jdbc.sql("SELECT user_id, attempts, install_id FROM mfa_challenges WHERE token_hash = ? AND expires_at > ?")
                .param(tokenHash).param(now)
                .query((rs, n) -> new Challenge(rs.getString("user_id"), rs.getInt("attempts"), rs.getString("install_id")))
                .optional();
    }

    /**
     * @return the number of failed tries on this challenge after counting one more
     */
    public int countChallengeFailure(byte[] tokenHash) {
        jdbc.sql("UPDATE mfa_challenges SET attempts = attempts + 1 WHERE token_hash = ?").param(tokenHash).update();
        return jdbc.sql("SELECT attempts FROM mfa_challenges WHERE token_hash = ?").param(tokenHash)
                .query(Integer.class).optional().orElse(Integer.MAX_VALUE);
    }

    public void deleteChallenge(byte[] tokenHash) {
        jdbc.sql("DELETE FROM mfa_challenges WHERE token_hash = ?").param(tokenHash).update();
    }

    // ------------------------------------------------------------------ passkey ceremonies

    /**
     * @param userCodeHash  keyed hash of the approval code of a passwordless sign-in, null for the other kinds
     * @param codeAttempts  wrong approval codes tried so far
     * @param codeVerified  true once the right code was typed
     * @param requestIp     the client address the request came from (as the server resolved it), or null
     * @param createdAt     when the request was made
     */
    public record Ceremony(String purpose, String userId, byte[] challengeHash, String requestJson, String passkeyName,
                           String status, String passkeyId, byte[] userCodeHash, int codeAttempts, boolean codeVerified,
                           String requestIp, LocalDateTime createdAt) {
    }

    public void insertCeremony(byte[] idHash, String purpose, String userId, byte[] challengeHash, String requestJson,
                               String passkeyName, LocalDateTime now, LocalDateTime expiresAt) {
        jdbc.sql("INSERT INTO webauthn_ceremonies (id_hash, purpose, user_id, challenge_hash, request_json, passkey_name, "
                        + "status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)")
                .param(idHash).param(purpose)
                .param(userId == null ? new SqlParameterValue(Types.VARCHAR, null) : userId)
                .param(challengeHash == null ? new SqlParameterValue(Types.VARBINARY, null) : challengeHash)
                .param(requestJson)
                .param(passkeyName == null ? new SqlParameterValue(Types.VARCHAR, null) : passkeyName)
                .param(now).param(expiresAt).update();
    }

    /**
     * A sign-in with a passkey alone: like {@link #insertCeremony} and with the keyed hash of the approval code and the address the
     * request came from.
     */
    public void insertPasswordlessCeremony(byte[] idHash, byte[] pollTokenHash, byte[] userCodeHash, String requestIp, String requestJson,
                                           LocalDateTime now, LocalDateTime expiresAt) {
        jdbc.sql("INSERT INTO webauthn_ceremonies (id_hash, purpose, user_id, challenge_hash, user_code_hash, request_ip, request_json, "
                        + "status, created_at, expires_at) VALUES (?, 'PASSKEY_LOGIN', NULL, ?, ?, ?, ?, 'PENDING', ?, ?)")
                .param(idHash).param(pollTokenHash).param(userCodeHash).param(requestIp).param(requestJson)
                .param(now).param(expiresAt).update();
    }

    /** Remembers where a second-step ceremony was requested from, for the approval page. */
    public void setCeremonyRequestIp(byte[] idHash, String requestIp) {
        jdbc.sql("UPDATE webauthn_ceremonies SET request_ip = ? WHERE id_hash = ?").param(requestIp).param(idHash).update();
    }

    public Optional<Ceremony> findCeremony(byte[] idHash, LocalDateTime now) {
        return jdbc.sql("SELECT purpose, user_id, challenge_hash, request_json, passkey_name, status, passkey_id, user_code_hash, "
                        + "code_attempts, code_verified, request_ip, created_at "
                        + "FROM webauthn_ceremonies WHERE id_hash = ? AND expires_at > ?")
                .param(idHash).param(now)
                .query((rs, n) -> new Ceremony(rs.getString("purpose"), rs.getString("user_id"),
                        rs.getBytes("challenge_hash"), rs.getString("request_json"), rs.getString("passkey_name"),
                        rs.getString("status"), rs.getString("passkey_id"), rs.getBytes("user_code_hash"),
                        rs.getInt("code_attempts"), rs.getBoolean("code_verified"), rs.getString("request_ip"),
                        rs.getTimestamp("created_at").toLocalDateTime())).optional();
    }

    /**
     * Uses up one try at the approval code of a waiting passwordless ceremony.
     *
     * @return the number of tries used including this one, or -1 if the ceremony is not waiting, has no code, or has no tries left
     */
    public int claimCodeAttempt(byte[] idHash, int maxAttempts) {
        int changed = jdbc.sql("UPDATE webauthn_ceremonies SET code_attempts = code_attempts + 1 WHERE id_hash = ? AND status = 'PENDING' "
                        + "AND purpose = 'PASSKEY_LOGIN' AND user_code_hash IS NOT NULL AND code_verified = 0 AND code_attempts < ?")
                .param(idHash).param(maxAttempts).update();
        if (changed != 1) {
            return -1;
        }
        return jdbc.sql("SELECT code_attempts FROM webauthn_ceremonies WHERE id_hash = ?").param(idHash).query(Integer.class).single();
    }

    /** Marks the right code as typed. True only once: a second call finds it already used. */
    public boolean markCodeVerified(byte[] idHash) {
        return jdbc.sql("UPDATE webauthn_ceremonies SET code_verified = 1 WHERE id_hash = ? AND status = 'PENDING' AND code_verified = 0")
                .param(idHash).update() == 1;
    }

    /** CONFIRM to DONE (or FAILED): the approver confirmed (or the ceremony is over). True only from CONFIRM. */
    public boolean completeConfirmedCeremony(byte[] idHash, String status) {
        return jdbc.sql("UPDATE webauthn_ceremonies SET status = ? WHERE id_hash = ? AND status = 'CONFIRM'")
                .param(status).param(idHash).update() == 1;
    }

    /** Ends a ceremony whatever state it is in (too many wrong codes). */
    public void failCeremony(byte[] idHash) {
        jdbc.sql("UPDATE webauthn_ceremonies SET status = 'FAILED' WHERE id_hash = ? AND status IN ('PENDING','CONFIRM')")
                .param(idHash).update();
    }

    /**
     * Moves a waiting ceremony to its end state. Returns false if it was not waiting any more, so a ceremony
     * is finished at most once.
     */
    public boolean finishCeremony(byte[] idHash, String status, String passkeyId) {
        return jdbc.sql("UPDATE webauthn_ceremonies SET status = ?, passkey_id = ? WHERE id_hash = ? AND status = 'PENDING'")
                .param(status)
                .param(passkeyId == null ? new SqlParameterValue(Types.VARCHAR, null) : passkeyId)
                .param(idHash).update() == 1;
    }

    /**
     * Ends a passwordless ceremony once the passkey has said which account it belongs to.
     */
    public boolean finishPasswordlessCeremony(byte[] idHash, String status, String userId) {
        return jdbc.sql("UPDATE webauthn_ceremonies SET status = ?, user_id = ? WHERE id_hash = ? AND status = 'PENDING'")
                .param(status)
                .param(userId == null ? new SqlParameterValue(Types.VARCHAR, null) : userId)
                .param(idHash).update() == 1;
    }

    public void deleteCeremony(byte[] idHash) {
        jdbc.sql("DELETE FROM webauthn_ceremonies WHERE id_hash = ?").param(idHash).update();
    }

    // ------------------------------------------------------------------ mailed codes

    public record EmailCode(String email, byte[] codeHash, int attempts, LocalDateTime sentAt, LocalDateTime expiresAt) {
    }

    public void saveEmailCode(String userId, String email, byte[] codeHash, LocalDateTime now, LocalDateTime expiresAt) {
        jdbc.sql("INSERT INTO email_codes (user_id, email, code_hash, attempts, sent_at, expires_at) VALUES (?, ?, ?, 0, ?, ?) "
                        + "ON DUPLICATE KEY UPDATE email = VALUES(email), code_hash = VALUES(code_hash), attempts = 0, "
                        + "sent_at = VALUES(sent_at), expires_at = VALUES(expires_at)")
                .param(userId).param(email).param(codeHash).param(now).param(expiresAt).update();
    }

    public Optional<EmailCode> findEmailCode(String userId) {
        return jdbc.sql("SELECT email, code_hash, attempts, sent_at, expires_at FROM email_codes WHERE user_id = ?")
                .param(userId)
                .query((rs, n) -> new EmailCode(rs.getString("email"), rs.getBytes("code_hash"), rs.getInt("attempts"),
                        rs.getObject("sent_at", LocalDateTime.class), rs.getObject("expires_at", LocalDateTime.class)))
                .optional();
    }

    public void countEmailCodeFailure(String userId) {
        jdbc.sql("UPDATE email_codes SET attempts = attempts + 1 WHERE user_id = ?").param(userId).update();
    }

    public void deleteEmailCode(String userId) {
        jdbc.sql("DELETE FROM email_codes WHERE user_id = ?").param(userId).update();
    }

    // ------------------------------------------------------------------ email on the account

    public record Contact(String email, boolean verified) {
    }

    public Contact contact(String userId) {
        return jdbc.sql("SELECT email, email_verified_at FROM users WHERE id = ?").param(userId)
                .query((rs, n) -> new Contact(rs.getString("email"), rs.getObject("email_verified_at") != null))
                .optional().orElse(new Contact(null, false));
    }

    /**
     * Sets or changes the address. Verification is cleared, because the new address is not proven yet.
     *
     * @throws org.springframework.dao.DuplicateKeyException if another account has the address
     */
    public void setEmail(String userId, String email, LocalDateTime now) {
        jdbc.sql("UPDATE users SET email = ?, email_verified_at = NULL, updated_at = ? WHERE id = ?")
                .param(email).param(now).param(userId).update();
    }

    public boolean markEmailVerified(String userId, String email, LocalDateTime now) {
        return jdbc.sql("UPDATE users SET email_verified_at = ?, updated_at = ? WHERE id = ? AND email = ?")
                .param(now).param(now).param(userId).param(email).update() == 1;
    }

    // ------------------------------------------------------------------ reset and housekeeping

    /**
     * Removes every second factor of an account, for a person who lost them. The password is untouched.
     */
    public void deleteAllFactors(String userId) {
        tx.executeWithoutResult(status -> {
            jdbc.sql("UPDATE users SET passkey_login = 0 WHERE id = ?").param(userId).update();
            jdbc.sql("DELETE FROM user_totp WHERE user_id = ?").param(userId).update();
            jdbc.sql("DELETE FROM recovery_codes WHERE user_id = ?").param(userId).update();
            jdbc.sql("DELETE FROM passkeys WHERE user_id = ?").param(userId).update();
            jdbc.sql("DELETE FROM mfa_challenges WHERE user_id = ?").param(userId).update();
            jdbc.sql("DELETE FROM webauthn_ceremonies WHERE user_id = ?").param(userId).update();
        });
    }

    public int purgeExpired(LocalDateTime now) {
        int a = jdbc.sql("DELETE FROM mfa_challenges WHERE expires_at < ?").param(now).update();
        int b = jdbc.sql("DELETE FROM webauthn_ceremonies WHERE expires_at < ?").param(now).update();
        int c = jdbc.sql("DELETE FROM email_codes WHERE expires_at < ?").param(now.minusDays(1)).update();
        int d = jdbc.sql("DELETE FROM user_totp WHERE confirmed_at IS NULL AND created_at < ?").param(now.minusHours(1)).update();
        return a + b + c + d;
    }
}
