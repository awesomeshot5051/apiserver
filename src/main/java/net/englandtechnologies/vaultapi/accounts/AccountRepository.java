package net.englandtechnologies.vaultapi.accounts;

import net.englandtechnologies.vaultapi.auth.KdfParams;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;

/**
 * Account creation and roles. All SQL is parameterized and all
 * timestamps come from the application in UTC.
 */
@Repository
public class AccountRepository {

    private final JdbcClient jdbc;
    private final TransactionTemplate tx;

    public AccountRepository(JdbcClient jdbc, TransactionTemplate tx) {
        this.jdbc = jdbc;
        this.tx = tx;
    }

    // ------------------------------------------------------------------ roles

    public boolean superAdminExists() {
        return jdbc.sql("SELECT COUNT(*) FROM system_owner").query(Integer.class).single() > 0;
    }

    /**
     * @return SUPERADMIN if the account is the system owner, ADMIN if it has the {@code admin}
     * template, otherwise USER
     */
    public Role roleOf(String userId) {
        Boolean owner = jdbc.sql("SELECT EXISTS(SELECT 1 FROM system_owner WHERE user_id = ?)")
                .param(userId).query(Boolean.class).single();
        if (Boolean.TRUE.equals(owner)) {
            return Role.SUPERADMIN;
        }
        Boolean admin = jdbc.sql("SELECT EXISTS(SELECT 1 FROM user_templates ut "
                        + "JOIN attribute_templates t ON t.id = ut.template_id "
                        + "WHERE ut.user_id = ? AND t.name = 'admin')")
                .param(userId).query(Boolean.class).single();
        return Boolean.TRUE.equals(admin) ? Role.ADMIN : Role.USER;
    }

    public int pendingCount() {
        return jdbc.sql("SELECT COUNT(*) FROM users WHERE status = 'PENDING'").query(Integer.class).single();
    }

    // ------------------------------------------------------------------ account creation

    /**
     * Creates the one SuperAdmin: inserts the account with the {@code admin} template and takes
     * the single {@code system_owner} row, in one transaction. If a SuperAdmin already exists
     * nothing is kept.
     *
     * @throws ApiException setup_closed if a SuperAdmin already exists, username_taken
     */
    public void createSuperAdmin(NewAccount account, LocalDateTime now) {
        tx.executeWithoutResult(status -> {
            insertAccount(account, "admin", null, now);
            try {
                jdbc.sql("INSERT INTO system_owner (singleton, user_id, created_at) VALUES (1, ?, ?)")
                        .param(account.id()).param(now).update();
            } catch (DuplicateKeyException e) {
                throw ApiException.setupClosed();
            }
        });
    }

    /**
     * Creates an ordinary account (template {@code user} or {@code admin}).
     *
     * @param grantedBy the id of the account that created it, recorded on the template grant
     * @throws ApiException username_taken
     */
    public void createAccount(NewAccount account, String templateName, String grantedBy, LocalDateTime now) {
        tx.executeWithoutResult(status -> insertAccount(account, templateName, grantedBy, now));
    }

    private void insertAccount(NewAccount a, String templateName, String grantedBy, LocalDateTime now) {
        Integer templateId = jdbc.sql("SELECT id FROM attribute_templates WHERE name = ?")
                .param(templateName).query(Integer.class).optional()
                .orElseThrow(() -> new IllegalStateException("Template missing: " + templateName));
        try {
            boolean v2 = a.sigPublicKey() != null;
            if (v2 == (a.authHash() != null)) {
                throw new IllegalArgumentException("An account has either an auth hash (old login) or a public key (v2 login), never both and never neither.");
            }
            // A v2 account is V2 from the start: it was created with a key that proved it was held, so there is no pending step
            // and there never was a v1 hash.
            jdbc.sql("INSERT INTO users (id, username, display_name, kdf_salt, kdf_version, kdf_iterations, "
                            + "kdf_memory_kib, kdf_parallelism, auth_hash, auth_scheme, sig_public_key, v2_upgraded_at, status, "
                            + "must_change_password, failed_attempts, lockout_count, password_changed_at, created_at, updated_at, email) "
                            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?)")
                    .param(a.id()).param(a.username()).param(a.displayName()).param(a.salt())
                    .param(a.kdf().version()).param(a.kdf().iterations()).param(a.kdf().memoryKib())
                    .param(a.kdf().parallelism())
                    .param(a.authHash() == null ? new org.springframework.jdbc.core.SqlParameterValue(java.sql.Types.VARCHAR, null) : a.authHash())
                    .param(v2 ? "V2" : "V1")
                    .param(v2 ? a.sigPublicKey() : new org.springframework.jdbc.core.SqlParameterValue(java.sql.Types.VARBINARY, null))
                    .param(v2 ? now : new org.springframework.jdbc.core.SqlParameterValue(java.sql.Types.TIMESTAMP, null))
                    .param(a.status()).param(a.mustChangePassword())
                    .param(now).param(now).param(now)
                    .param(a.email() == null ? new org.springframework.jdbc.core.SqlParameterValue(java.sql.Types.VARCHAR, null) : a.email())
                    .update();
        } catch (DuplicateKeyException e) {
            // Two unique keys can be hit: the username and the email address.
            throw String.valueOf(e.getMessage()).contains("uq_users_email") ? ApiException.emailTaken() : ApiException.usernameTaken();
        }
        if (grantedBy == null) {
            jdbc.sql("INSERT INTO user_templates (user_id, template_id, granted_by, granted_at) VALUES (?, ?, NULL, ?)")
                    .param(a.id()).param(templateId).param(now).update();
        } else {
            jdbc.sql("INSERT INTO user_templates (user_id, template_id, granted_by, granted_at) VALUES (?, ?, ?, ?)")
                    .param(a.id()).param(templateId).param(grantedBy).param(now).update();
        }
    }

    /**
     * Everything stored for a new account.
     *
     * @param authHash Argon2id hash of the client's derived auth key (never the password)
     * @param status   {@code ACTIVE} or {@code DISABLED}
     * @param email    normalized address, or null
     */
    public record NewAccount(String id, String username, String displayName, byte[] salt, KdfParams kdf,
                             String authHash, String status, boolean mustChangePassword, String email, byte[] sigPublicKey) {
        /**
         * An account on the old login, with an email address or none.
         */
        public NewAccount(String id, String username, String displayName, byte[] salt, KdfParams kdf,
                          String authHash, String status, boolean mustChangePassword, String email) {
            this(id, username, displayName, salt, kdf, authHash, status, mustChangePassword, email, null);
        }

        /**
         * An account on the old login without an email address.
         */
        public NewAccount(String id, String username, String displayName, byte[] salt, KdfParams kdf,
                          String authHash, String status, boolean mustChangePassword) {
            this(id, username, displayName, salt, kdf, authHash, status, mustChangePassword, null, null);
        }

        /**
         * An account that signs in with the v2 login from the start: no auth hash anywhere, only the public key. {@code sigPublicKey}
         * non-null means scheme V2.
         */
        public static NewAccount v2(String id, String username, String displayName, byte[] salt, KdfParams kdf, byte[] sigPublicKey,
                                    String status, boolean mustChangePassword, String email) {
            return new NewAccount(id, username, displayName, salt, kdf, null, status, mustChangePassword, email, sigPublicKey);
        }
    }
}
