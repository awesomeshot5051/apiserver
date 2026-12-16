package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.SqlParameterValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.support.TransactionTemplate;

import java.sql.Types;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

/**
 * Reads and writes the users and user_templates tables. All SQL is parameterized, and all
 * timestamps are supplied by the application in UTC.
 */
@Repository
public class UserRepository {

    private static final String SELECT_COLUMNS =
            "SELECT id, username, display_name, kdf_salt, kdf_version, kdf_iterations, kdf_memory_kib, "
                    + "kdf_parallelism, auth_hash, status, must_change_password, locked_until, mfa_required, passkey_login, "
                    + "auth_scheme, sig_public_key, sig_key_id FROM users ";

    private static final RowMapper<UserRow> USER_ROW = (rs, n) -> {
        int keyIdValue = rs.getInt("sig_key_id");
        Integer keyId = rs.wasNull() ? null : keyIdValue; // wasNull() refers to the column read just before it
        return new UserRow(
                rs.getString("id"),
                rs.getString("username"),
                rs.getString("display_name"),
                rs.getBytes("kdf_salt"),
                new KdfParams(rs.getInt("kdf_version"), rs.getInt("kdf_iterations"),
                        rs.getInt("kdf_memory_kib"), rs.getInt("kdf_parallelism")),
                rs.getString("auth_hash"),
                rs.getString("status"),
                rs.getBoolean("must_change_password"),
                rs.getObject("locked_until", LocalDateTime.class),
                rs.getBoolean("mfa_required"), rs.getBoolean("passkey_login"),
                AuthScheme.valueOf(rs.getString("auth_scheme")),
                rs.getBytes("sig_public_key"),
                keyId);
    };

    private final JdbcClient jdbc;
    private final TransactionTemplate tx;
    private final VaultProperties.Limits limits;

    public UserRepository(JdbcClient jdbc, TransactionTemplate tx, VaultProperties properties) {
        this.jdbc = jdbc;
        this.tx = tx;
        this.limits = properties.limits();
    }

    public Optional<UserRow> findByUsername(String canonicalUsername) {
        return jdbc.sql(SELECT_COLUMNS + "WHERE username = ?")
                .param(canonicalUsername)
                .query(USER_ROW)
                .optional();
    }

    public Optional<UserRow> findById(String id) {
        return jdbc.sql(SELECT_COLUMNS + "WHERE id = ?")
                .param(id)
                .query(USER_ROW)
                .optional();
    }

    /**
     * @return every distinct Argon2 parameter set that accounts use
     */
    public List<KdfParams> distinctKdfProfiles() {
        return jdbc.sql("SELECT DISTINCT kdf_version, kdf_iterations, kdf_memory_kib, kdf_parallelism "
                        + "FROM users ORDER BY kdf_version, kdf_iterations, kdf_memory_kib, kdf_parallelism")
                .query((rs, n) -> new KdfParams(rs.getInt("kdf_version"), rs.getInt("kdf_iterations"),
                        rs.getInt("kdf_memory_kib"), rs.getInt("kdf_parallelism")))
                .list();
    }

    /**
     * Records one failed login for an existing, active, unlocked account.
     *
     * <p>Rule: {@code maxFailedAttempts} failures inside {@code failureWindow} lock the account.
     * The Nth lock lasts {@code lockoutMinutes[N-1]} (the last value repeats). The row is locked
     * for the duration of the update, so concurrent guesses are counted one at a time.</p>
     */
    public void recordFailure(String userId, LocalDateTime now) {
        tx.executeWithoutResult(status -> {
            var row = jdbc.sql("SELECT failed_attempts, failed_window_started_at, lockout_count, locked_until "
                            + "FROM users WHERE id = ? FOR UPDATE")
                    .param(userId)
                    .query((rs, n) -> new Object[]{
                            rs.getInt("failed_attempts"),
                            rs.getObject("failed_window_started_at", LocalDateTime.class),
                            rs.getInt("lockout_count"),
                            rs.getObject("locked_until", LocalDateTime.class)})
                    .optional();
            if (row.isEmpty()) {
                return;
            }
            int attempts = (Integer) row.get()[0];
            LocalDateTime windowStart = (LocalDateTime) row.get()[1];
            int lockoutCount = (Integer) row.get()[2];
            LocalDateTime lockedUntil = (LocalDateTime) row.get()[3];

            if (lockedUntil != null && lockedUntil.isAfter(now)) {
                // Already locked. Do not extend the lock for attempts made while locked.
                return;
            }

            Duration window = limits.failureWindow();
            if (windowStart == null || windowStart.plus(window).isBefore(now)) {
                attempts = 1;
                windowStart = now;
            } else {
                attempts += 1;
            }

            LocalDateTime newLockedUntil = null;
            if (attempts >= limits.maxFailedAttempts()) {
                lockoutCount += 1;
                List<Integer> minutes = limits.lockoutMinutes();
                int index = Math.min(lockoutCount - 1, minutes.size() - 1);
                newLockedUntil = now.plusMinutes(minutes.get(index));
                attempts = 0;
                windowStart = null;
            }

            jdbc.sql("UPDATE users SET failed_attempts = ?, failed_window_started_at = ?, lockout_count = ?, "
                            + "locked_until = ?, updated_at = ? WHERE id = ?")
                    .param(attempts)
                    .param(nullable(windowStart, Types.TIMESTAMP))
                    .param(lockoutCount)
                    .param(nullable(newLockedUntil, Types.TIMESTAMP))
                    .param(now)
                    .param(userId)
                    .update();
        });
    }

    /**
     * Records a successful login: clears all failure state and optionally replaces the stored
     * hash when its parameters are out of date.
     *
     * @param newAuthHash a replacement hash, or null to keep the current one
     */
    public void recordSuccess(String userId, LocalDateTime now, String newAuthHash) {
        if (newAuthHash == null) {
            jdbc.sql("UPDATE users SET failed_attempts = 0, failed_window_started_at = NULL, lockout_count = 0, "
                            + "locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?")
                    .param(now).param(now).param(userId)
                    .update();
        } else {
            jdbc.sql("UPDATE users SET failed_attempts = 0, failed_window_started_at = NULL, lockout_count = 0, "
                            + "locked_until = NULL, last_login_at = ?, auth_hash = ?, updated_at = ? WHERE id = ?")
                    .param(now).param(newAuthHash).param(now).param(userId)
                    .update();
        }
    }

    /**
     * Replaces only the stored verifier hash (its parameters were out of date), leaving everything else alone.
     */
    public void replaceAuthHash(String userId, String newAuthHash) {
        jdbc.sql("UPDATE users SET auth_hash = ? WHERE id = ?").param(newAuthHash).param(userId).update();
    }

    /**
     * Registers a v2 public key for an account that still signs in with v1. One guarded statement: it changes nothing unless the
     * account is on V1 and still holds its v1 hash, so it can only ever move an account forward from where it is.
     *
     * @return true if the account is now V2_PENDING
     */
    public boolean upgradeToV2Pending(String userId, byte[] publicKey, LocalDateTime now) {
        return jdbc.sql("UPDATE users SET auth_scheme = 'V2_PENDING', sig_public_key = ?, sig_key_id = NULL, updated_at = ? "
                        + "WHERE id = ? AND auth_scheme = 'V1' AND auth_hash IS NOT NULL")
                .param(publicKey).param(now).param(userId)
                .update() == 1;
    }

    /**
     * The first successful v2 login: V2_PENDING becomes V2 and the retention period for the v1 hash starts.
     *
     * @return true if this call made the change (false if the account was not V2_PENDING, for example a concurrent first login)
     */
    public boolean markV2Active(String userId, LocalDateTime now) {
        return jdbc.sql("UPDATE users SET auth_scheme = 'V2', v2_upgraded_at = ?, updated_at = ? "
                        + "WHERE id = ? AND auth_scheme = 'V2_PENDING'")
                .param(now).param(now).param(userId)
                .update() == 1;
    }

    /**
     * Clears the v1 hash of every V2 account whose first v2 login is older than the cutoff.
     *
     * @return how many hashes were cleared
     */
    public int clearExpiredV1Hashes(LocalDateTime cutoff) {
        return jdbc.sql("UPDATE users SET auth_hash = NULL WHERE auth_scheme = 'V2' AND auth_hash IS NOT NULL AND v2_upgraded_at < ?")
                .param(cutoff)
                .update();
    }

    /**
     * Puts an account back on the v1 login (the rollback of an upgrade). Only possible while the v1 hash still exists, which the
     * database also enforces.
     *
     * @return true if the account is on V1 again
     */
    public boolean resetToV1(String userId, LocalDateTime now) {
        return jdbc.sql("UPDATE users SET auth_scheme = 'V1', sig_public_key = NULL, sig_key_id = NULL, v2_upgraded_at = NULL, "
                        + "updated_at = ? WHERE id = ? AND auth_hash IS NOT NULL")
                .param(now).param(userId)
                .update() == 1;
    }

    /**
     * Replaces the credentials of a v2 account after a password change: new salt and parameters, a new public key, and no v1 hash
     * at all. The old v1 hash belongs to the old password, so it must not outlive the change. Everything else is as in
     * {@link #changeCredentials}.
     */
    public void changeCredentialsV2(String userId, byte[] kdfSalt, KdfParams kdf, byte[] publicKey, LocalDateTime now) {
        jdbc.sql("UPDATE users SET kdf_salt = ?, kdf_version = ?, kdf_iterations = ?, kdf_memory_kib = ?, kdf_parallelism = ?, "
                        + "auth_scheme = 'V2', sig_public_key = ?, sig_key_id = NULL, auth_hash = NULL, "
                        + "v2_upgraded_at = COALESCE(v2_upgraded_at, ?), must_change_password = 0, password_changed_at = ?, "
                        + "failed_attempts = 0, failed_window_started_at = NULL, lockout_count = 0, locked_until = NULL, updated_at = ? "
                        + "WHERE id = ?")
                .param(kdfSalt).param(kdf.version()).param(kdf.iterations()).param(kdf.memoryKib()).param(kdf.parallelism())
                .param(publicKey).param(now).param(now).param(now).param(userId)
                .update();
    }

    /**
     * Creates an account and assigns it one template, atomically. Used by the create-user
     * command. Attributes are not copied: the template stays the single source of truth and
     * effective attributes are computed when a decision is made.
     *
     * @throws IllegalArgumentException if the template does not exist
     * @throws org.springframework.dao.DuplicateKeyException if the username is taken
     */
    public void createUser(String id, String canonicalUsername, String displayName, byte[] kdfSalt, KdfParams kdf,
                           String authHash, String templateName, LocalDateTime now) {
        createUser(id, canonicalUsername, displayName, kdfSalt, kdf, authHash, null, templateName, now);
    }

    /**
     * Like the one above, and with a public key instead of an auth hash the account is a V2 account from the start (exactly one of the
     * two is given).
     */
    public void createUser(String id, String canonicalUsername, String displayName, byte[] kdfSalt, KdfParams kdf,
                           String authHash, byte[] sigPublicKey, String templateName, LocalDateTime now) {
        if ((authHash == null) == (sigPublicKey == null)) {
            throw new IllegalArgumentException("Give either an auth hash or a public key.");
        }
        tx.executeWithoutResult(status -> {
            Integer templateId = jdbc.sql("SELECT id FROM attribute_templates WHERE name = ?")
                    .param(templateName)
                    .query(Integer.class)
                    .optional()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown template: " + templateName));

            jdbc.sql("INSERT INTO users (id, username, display_name, kdf_salt, kdf_version, kdf_iterations, "
                            + "kdf_memory_kib, kdf_parallelism, auth_hash, auth_scheme, sig_public_key, v2_upgraded_at, status, "
                            + "must_change_password, failed_attempts, lockout_count, password_changed_at, created_at, updated_at) "
                            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 0, 0, 0, ?, ?, ?)")
                    .param(id)
                    .param(canonicalUsername)
                    .param(displayName)
                    .param(kdfSalt)
                    .param(kdf.version())
                    .param(kdf.iterations())
                    .param(kdf.memoryKib())
                    .param(kdf.parallelism())
                    .param(authHash == null ? new org.springframework.jdbc.core.SqlParameterValue(java.sql.Types.VARCHAR, null) : authHash)
                    .param(sigPublicKey == null ? "V1" : "V2")
                    .param(sigPublicKey == null ? new org.springframework.jdbc.core.SqlParameterValue(java.sql.Types.VARBINARY, null) : sigPublicKey)
                    .param(sigPublicKey == null ? new org.springframework.jdbc.core.SqlParameterValue(java.sql.Types.TIMESTAMP, null) : now)
                    .param(now)
                    .param(now)
                    .param(now)
                    .update();

            jdbc.sql("INSERT INTO user_templates (user_id, template_id, granted_by, granted_at) "
                            + "VALUES (?, ?, NULL, ?)")
                    .param(id)
                    .param(templateId)
                    .param(now)
                    .update();
        });
    }

    /**
     * Replaces the credentials of an account after a password change: new salt, parameters and
     * verifier hash, the must-change flag cleared, and all failure state reset.
     */
    public void changeCredentials(String userId, byte[] kdfSalt, KdfParams kdf, String authHash, LocalDateTime now) {
        jdbc.sql("UPDATE users SET kdf_salt = ?, kdf_version = ?, kdf_iterations = ?, kdf_memory_kib = ?, "
                        + "kdf_parallelism = ?, auth_hash = ?, must_change_password = 0, password_changed_at = ?, failed_attempts = 0, "
                        + "failed_window_started_at = NULL, lockout_count = 0, locked_until = NULL, updated_at = ? "
                        + "WHERE id = ?")
                .param(kdfSalt).param(kdf.version()).param(kdf.iterations()).param(kdf.memoryKib())
                .param(kdf.parallelism()).param(authHash).param(now).param(now).param(userId)
                .update();
    }

    /**
     * JdbcClient needs a declared SQL type to bind a null. Non-null values pass through as they are.
     */
    private static Object nullable(Object value, int sqlType) {
        return value == null ? new SqlParameterValue(sqlType, null) : value;
    }
}
