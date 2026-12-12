package net.englandtechnologies.vaultapi.auth;

import java.time.LocalDateTime;

/**
 * One row of the users table, as needed by login.
 *
 * @param id                  the user's UUID as text
 * @param username            canonical (normalized) username
 * @param displayName         name to show in the UI
 * @param kdfSalt             16-byte Argon2 salt for the client
 * @param kdf                 Argon2 parameters for the client
 * @param authHash            server-side Argon2id hash of the client auth value
 * @param status              ACTIVE or DISABLED
 * @param mustChangePassword  whether the client should force a password change
 * @param lockedUntil         end of the current lockout (UTC), or null
 * @param mfaRequired         an administrator requires a second factor of this account
 * @param passkeyLogin        the account signs in with a passkey instead of the password (when the server allows it)
 */
public record UserRow(
        String id,
        String username,
        String displayName,
        byte[] kdfSalt,
        KdfParams kdf,
        String authHash,
        String status,
        boolean mustChangePassword,
        LocalDateTime lockedUntil,
        boolean mfaRequired,
        boolean passkeyLogin
) {

    public boolean isActive() {
        return "ACTIVE".equals(status);
    }

    public boolean isLocked(LocalDateTime now) {
        return lockedUntil != null && lockedUntil.isAfter(now);
    }
}
