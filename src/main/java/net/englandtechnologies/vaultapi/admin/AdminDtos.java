package net.englandtechnologies.vaultapi.admin;

import java.util.List;

/**
 * Request and response bodies of the administration endpoints. Field names are the wire format.
 */
public final class AdminDtos {

    private AdminDtos() {
    }

    public record OkResponse(boolean ok) {
    }

    /**
     * @param role         USER, ADMIN or SUPERADMIN
     * @param status       ACTIVE or DISABLED
     * @param lastLoginAt  epoch milliseconds, or null if never or if the caller may not see it
     * @param authScheme   {@code V1} (still signs in with the replayable auth key), {@code V2_PENDING} (a v2 key is registered, v1
     *                     still works until its first v2 login) or {@code V2}
     */
    public record UserSummary(String id, String username, String displayName, String role, String status,
                              Long lastLoginAt, boolean mfaRequired, boolean mfaEnabled, String authScheme) {
    }

    /** @param required whether an administrator requires a second factor of this account */
    public record MfaRequirementRequest(Boolean required) {
    }

    /**
     * @param requiredFor          NONE, ADMINS (admins and the SuperAdmin) or ALL
     * @param passkeyLoginAllowed  accounts may choose to sign in with a passkey instead of the password
     */
    public record MfaPolicyRequest(String requiredFor, Boolean passkeyLoginAllowed) {
    }

    public record MfaPolicyResponse(boolean ok, String requiredFor, boolean passkeyLoginAllowed) {
    }

    public record UserListResponse(boolean ok, List<UserSummary> users) {
    }

    /**
     * Both fields are optional; only the ones present are changed.
     *
     * @param role   USER or ADMIN
     * @param status ACTIVE or DISABLED
     */
    public record UpdateUserRequest(String role, String status) {
    }

    public record ChangeUsernameRequest(String newUsername) {
    }

    public record UsernameResponse(boolean ok, String username) {
    }

    /**
     * @param granted for a template: whether the template grants it. For a user: whether the account
     *                effectively has it (templates, personal grants and personal revocations together).
     * @param fromTemplate only for users: true if the account's templates grant it
     * @param custom       true if the SuperAdmin created this permission (it can be deleted)
     */
    public record AccessEntry(String key, String description, boolean granted, boolean fromTemplate,
                              boolean custom) {
    }

    /**
     * @param action the permission's action name, for example {@code reports.view}. The attribute
     *               that templates and users are granted is {@code can.<action>}.
     */
    public record CreatePermissionRequest(String action, String description) {
    }

    public record PermissionResponse(boolean ok, String key) {
    }

    /**
     * @param templates only for a user: the custom permission sets and whether the user has each; otherwise null
     */
    public record AccessResponse(boolean ok, String name, List<AccessEntry> attributes, List<TemplateRef> templates) {
    }

    public record TemplateRef(String name, boolean assigned) {
    }

    public record TemplateListResponse(boolean ok, List<TemplateRef> templates) {
    }

    /**
     * @param name    a name for the new permission set
     * @param granted the permission keys the set grants
     */
    public record CreateTemplateRequest(String name, List<String> granted) {
    }

    /**
     * @param templates the custom permission sets the user should have (every other custom set is removed)
     */
    public record UserTemplatesRequest(List<String> templates) {
    }

    /**
     * @param granted the attribute keys to grant. Everything else (of the boolean attributes) is revoked.
     */
    public record AccessUpdateRequest(List<String> granted) {
    }

    /** A permission set named in the body, so the name is never part of the address (a space or a non-ASCII letter would need encoding there). */
    public record TemplateNameRequest(String name) {
    }

    public record TemplateAccessUpdateRequest(String name, List<String> granted) {
    }

    public record PermissionNameRequest(String action) {
    }

    public record PasswordPolicy(int minLength, int maxLength, boolean requireUppercase, boolean requireNumber,
                                 boolean requireSpecial, int minEntropyBits, int expirationDays) {
    }

    public record PasswordPolicyResponse(boolean ok, PasswordPolicy policy) {
    }

    /**
     * @param currentAuthKey the caller's own auth key, to prove they know their password (an account on v1)
     * @param reauth         the v2 proof of the password (an account on v2)
     */
    public record SwitchUserRequest(String targetUserId, String currentAuthKey, net.englandtechnologies.vaultapi.auth.ReauthProof reauth) {
    }

    /**
     * @param mode DISABLED, APPROVAL or OPEN
     */
    public record RegistrationModeRequest(String mode) {
    }

    public record AdminContact(String id, String username, String displayName) {
    }

    public record AdminListResponse(boolean ok, List<AdminContact> admins) {
    }

    /**
     * @param adminId the admin to notify, or null for all admins
     */
    public record DeletionRequest(String adminId) {
    }

    public record Message(long id, String body, long createdAt) {
    }

    public record MessagesResponse(boolean ok, List<Message> messages) {
    }
}
