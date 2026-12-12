package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.accounts.Role;
import net.englandtechnologies.vaultapi.admin.SystemSettingsRepository;
import net.englandtechnologies.vaultapi.mfa.MfaRepository;
import org.springframework.stereotype.Component;

/**
 * Whether an account must have a second factor. It must when an administrator required it of that account,
 * or when the SuperAdmin's system-wide setting covers its role (ADMINS: admins and the SuperAdmin; ALL: everyone).
 *
 * <p>An account that must have one but has none can still sign in, so it can set one up, but the server
 * refuses everything else until it has (see {@link AuthService#authenticateSession(String)}).</p>
 */
@Component
public class MfaPolicy {

    private final SystemSettingsRepository settings;
    private final AccountRepository accounts;
    private final MfaRepository mfa;
    private final UserRepository users;

    public MfaPolicy(SystemSettingsRepository settings, AccountRepository accounts, MfaRepository mfa, UserRepository users) {
        this.settings = settings;
        this.accounts = accounts;
        this.mfa = mfa;
        this.users = users;
    }

    public boolean requiredFor(UserRow user) {
        if (user.mfaRequired()) {
            return true;
        }
        return switch (settings.mfaRequiredFor()) {
            case "ALL" -> true;
            case "ADMINS" -> accounts.roleOf(user.id()) != Role.USER;
            default -> false;
        };
    }

    public boolean requiredFor(String userId) {
        return users.findById(userId).map(this::requiredFor).orElse(false);
    }

    /**
     * @return true if a second factor is required of the account and it has none yet
     */
    public boolean setupRequired(UserRow user) {
        return requiredFor(user) && !mfa.hasSecondFactor(user.id());
    }
}
