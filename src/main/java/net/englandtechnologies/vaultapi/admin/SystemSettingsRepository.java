package net.englandtechnologies.vaultapi.admin;

import net.englandtechnologies.vaultapi.admin.AdminDtos.PasswordPolicy;
import org.springframework.jdbc.core.SqlParameterValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.support.TransactionTemplate;

import java.sql.Types;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;

/**
 * System-wide settings (key/value rows). Currently the password policy.
 *
 * <p>The server never sees passwords, so it cannot enforce composition rules. It stores the
 * policy and hands it to the client, which enforces it. The one rule the server can enforce
 * itself is expiry: a login reports "must change password" once the password is older than
 * {@code expirationDays}.</p>
 */
@Repository
public class SystemSettingsRepository {

    /** Hard limits no setting may go below, matching what the client and CLI already require. */
    public static final int FLOOR_LENGTH = 12;
    public static final int CEILING_LENGTH = 128;

    private static final PasswordPolicy DEFAULT_POLICY = new PasswordPolicy(FLOOR_LENGTH, CEILING_LENGTH,
            false, false, false, 60, 90);

    private final JdbcClient jdbc;
    private final TransactionTemplate tx;

    public SystemSettingsRepository(JdbcClient jdbc, TransactionTemplate tx) {
        this.jdbc = jdbc;
        this.tx = tx;
    }

    public PasswordPolicy passwordPolicy() {
        Map<String, String> values = new HashMap<>();
        jdbc.sql("SELECT setting_key, setting_value FROM system_settings WHERE setting_key LIKE 'password.%'")
                .query((rs, n) -> {
                    values.put(rs.getString(1), rs.getString(2));
                    return null;
                }).list();
        PasswordPolicy d = DEFAULT_POLICY;
        return new PasswordPolicy(
                intValue(values, "password.min_length", d.minLength()),
                intValue(values, "password.max_length", d.maxLength()),
                boolValue(values, "password.require_uppercase", d.requireUppercase()),
                boolValue(values, "password.require_number", d.requireNumber()),
                boolValue(values, "password.require_special", d.requireSpecial()),
                intValue(values, "password.min_entropy_bits", d.minEntropyBits()),
                intValue(values, "password.expiration_days", d.expirationDays()));
    }

    /** Who may create an account for themselves: nobody, anybody (then an admin approves), or anybody (active at once). */
    public static final java.util.Set<String> REGISTRATION_MODES = java.util.Set.of("DISABLED", "APPROVAL", "OPEN");

    /**
     * @return DISABLED (the default), APPROVAL or OPEN
     */
    public String registrationMode() {
        String mode = jdbc.sql("SELECT setting_value FROM system_settings WHERE setting_key = 'registration.mode'")
                .query(String.class).optional().orElse("DISABLED");
        return REGISTRATION_MODES.contains(mode) ? mode : "DISABLED";
    }

    public void saveRegistrationMode(String mode, String updatedBy, LocalDateTime now) {
        put("registration.mode", mode, updatedBy, now);
    }

    /** Whose second factor is mandatory: nobody, admins and the SuperAdmin, or everybody. */
    public static final java.util.Set<String> MFA_REQUIRED_FOR = java.util.Set.of("NONE", "ADMINS", "ALL");

    /**
     * @return NONE (the default), ADMINS or ALL
     */
    public String mfaRequiredFor() {
        String value = jdbc.sql("SELECT setting_value FROM system_settings WHERE setting_key = 'mfa.required_for'")
                .query(String.class).optional().orElse("NONE");
        return MFA_REQUIRED_FOR.contains(value) ? value : "NONE";
    }

    /**
     * @return whether accounts may sign in with a passkey alone (off by default)
     */
    public boolean passkeyLoginAllowed() {
        return "true".equals(jdbc.sql("SELECT setting_value FROM system_settings WHERE setting_key = 'passkey.login_allowed'")
                .query(String.class).optional().orElse("false"));
    }

    public void saveMfaSettings(String requiredFor, boolean passkeyLoginAllowed, String updatedBy, LocalDateTime now) {
        tx.executeWithoutResult(status -> {
            put("mfa.required_for", requiredFor, updatedBy, now);
            put("passkey.login_allowed", Boolean.toString(passkeyLoginAllowed), updatedBy, now);
        });
    }

    /**
     * @return null if valid, otherwise a short reason the policy is not acceptable
     */
    public static String validate(PasswordPolicy p) {
        if (p.minLength() < FLOOR_LENGTH || p.minLength() > CEILING_LENGTH) return "minLength";
        if (p.maxLength() < FLOOR_LENGTH || p.maxLength() > CEILING_LENGTH) return "maxLength";
        if (p.minLength() > p.maxLength()) return "minLength";
        if (p.minEntropyBits() < 0 || p.minEntropyBits() > 256) return "minEntropyBits";
        if (p.expirationDays() < 0 || p.expirationDays() > 3650) return "expirationDays";
        return null;
    }

    public void savePasswordPolicy(PasswordPolicy p, String updatedBy, LocalDateTime now) {
        tx.executeWithoutResult(status -> {
            put("password.min_length", Integer.toString(p.minLength()), updatedBy, now);
            put("password.max_length", Integer.toString(p.maxLength()), updatedBy, now);
            put("password.require_uppercase", Boolean.toString(p.requireUppercase()), updatedBy, now);
            put("password.require_number", Boolean.toString(p.requireNumber()), updatedBy, now);
            put("password.require_special", Boolean.toString(p.requireSpecial()), updatedBy, now);
            put("password.min_entropy_bits", Integer.toString(p.minEntropyBits()), updatedBy, now);
            put("password.expiration_days", Integer.toString(p.expirationDays()), updatedBy, now);
        });
    }

    private void put(String key, String value, String updatedBy, LocalDateTime now) {
        jdbc.sql("INSERT INTO system_settings (setting_key, setting_value, updated_at, updated_by) VALUES (?, ?, ?, ?) "
                        + "ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), "
                        + "updated_at = VALUES(updated_at), updated_by = VALUES(updated_by)")
                .param(key).param(value).param(now)
                .param(updatedBy == null ? new SqlParameterValue(Types.VARCHAR, null) : updatedBy)
                .update();
    }

    /**
     * @return true if password expiry is on and the user's password is older than the limit
     */
    public boolean passwordExpired(String userId, LocalDateTime now) {
        int days = passwordPolicy().expirationDays();
        if (days <= 0) {
            return false;
        }
        LocalDateTime since = jdbc.sql("SELECT COALESCE(password_changed_at, created_at) FROM users WHERE id = ?")
                .param(userId).query((rs, n) -> rs.getObject(1, LocalDateTime.class)).optional().orElse(null);
        return since != null && since.plusDays(days).isBefore(now);
    }

    private static int intValue(Map<String, String> values, String key, int fallback) {
        try {
            return values.containsKey(key) ? Integer.parseInt(values.get(key)) : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static boolean boolValue(Map<String, String> values, String key, boolean fallback) {
        return values.containsKey(key) ? Boolean.parseBoolean(values.get(key)) : fallback;
    }
}
