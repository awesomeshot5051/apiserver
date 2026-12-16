package net.englandtechnologies.vaultapi.accounts;

/**
 * Request and response bodies of the account endpoints. Field names are the wire format.
 *
 * <p>The client derives the auth key itself (login option b), so the server never receives a
 * password. A request carries the salt the client chose, the Argon2 parameters it used (which
 * must equal the server's current defaults), and the derived {@code authKey}.</p>
 */
public final class AccountDtos {

    private AccountDtos() {
    }

    /**
     * The Argon2id parameters a client must use for a new account.
     */
    public record KdfDefaultsResponse(String kdf, int iterations, int memoryKiB, int parallelism, int version) {
    }

    /**
     * @param role    {@code USER} or {@code ADMIN}. SUPERADMIN can never be requested here.
     * @param status  {@code ACTIVE} or {@code DISABLED}; omitted means ACTIVE
     * @param salt    base64url, 16 random bytes chosen by the client
     * @param authKey base64url, 32 bytes, derived on the client
     * @param email   optional here; the account can add one later
     */
    public record CreateUserRequest(String role, String status, String username, String displayName, String salt,
                                    int iterations, int memoryKiB, int parallelism, int version,
                                    String authKey, String email) {
    }

    /**
     * @param currentAuthKey auth key derived from the current password with the account's current salt (an account on v1)
     * @param reauth         the v2 proof of the current password (an account on v2, which sends this instead of the two auth keys)
     * @param newPublicKey   the Ed25519 key derived from the new password and the new salt (an account on v2), base64url, 32 bytes
     * @param newKeySignature the new key's signature over the {@code etvg-register-v2} transcript, which holds the challenge of
     *                       {@code reauth}, the new salt and the new cost (an account on v2), base64url, 64 bytes
     * @param salt           new random salt chosen by the client
     * @param newAuthKey     auth key derived from the new password with the new salt and the server's defaults
     * @param expectedRevision the revision of the vault key slots the client read. Required when the account has a
     *                       vault, and left out when it has none
     * @param vaultSlot      the new PASSWORD key slot, wrapping the same vault key for the new password. Required when
     *                       the account has a vault, and left out when it has none
     */
    public record ChangePasswordRequest(String currentAuthKey, String salt, int iterations, int memoryKiB,
                                        int parallelism, int version, String newAuthKey, Integer expectedRevision,
                                        net.englandtechnologies.vaultapi.vault.VaultDtos.SlotDto vaultSlot,
                                        net.englandtechnologies.vaultapi.auth.ReauthProof reauth, String newPublicKey,
                                        String newKeySignature) {
    }

    /**
     * @param revision the account's new vault slot revision, present only when a slot was replaced
     */
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    public record ChangePasswordResponse(boolean ok, Integer revision) {
    }

    public record OkResponse(boolean ok) {
    }

    /**
     * Self-registration. There is deliberately no role: a self-registered account is always a standard user.
     * The email address is required: it is how the person can be reached later (verification, password reset).
     */
    public record RegisterRequest(String username, String displayName, String salt, int iterations, int memoryKiB,
                                  int parallelism, int version, String authKey, String email) {
    }

    /**
     * @param status ACTIVE (can sign in now) or PENDING (waits for an administrator)
     */
    public record RegisterResponse(boolean ok, String status) {
    }

    /**
     * @param mode   DISABLED, APPROVAL or OPEN
     * @param policy the password policy the client enforces when the user picks a password
     * @param passkeyLogin the sign-in screen may offer "Sign in with a passkey" 
     */
    public record RegistrationStatusResponse(boolean ok, String mode,
                                             net.englandtechnologies.vaultapi.admin.AdminDtos.PasswordPolicy policy,
                                             boolean passkeyLogin) {
    }

    public record CreatedUser(String id, String username, String displayName, String role) {
    }

    public record CreatedUserResponse(boolean ok, CreatedUser user) {
    }
}
