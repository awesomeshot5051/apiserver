package net.englandtechnologies.vaultapi.web;

import org.springframework.http.HttpStatus;

/**
 * An error that is safe to send to the client. The code is a short fixed string, never text
 * built from request data or internal details.
 */
public final class ApiException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final HttpStatus status;
    private final String code;
    private final long retryAfterSeconds;

    private ApiException(HttpStatus status, String code, long retryAfterSeconds) {
        // No message and no stack trace: these are expected control-flow errors.
        super(code, null, false, false);
        this.status = status;
        this.code = code;
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public static ApiException badRequest() {
        return new ApiException(HttpStatus.BAD_REQUEST, "bad_request", 0);
    }

    /**
     * Used for unknown user, wrong password, disabled account and locked account alike,
     * so the response never reveals which one it was.
     */
    public static ApiException invalidCredentials() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "invalid_credentials", 0);
    }

    public static ApiException invalidSession() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "invalid_session", 0);
    }

    public static ApiException rateLimited(long retryAfterSeconds) {
        return new ApiException(HttpStatus.TOO_MANY_REQUESTS, "rate_limited", retryAfterSeconds);
    }

    /**
     * The caller is signed in but may not do this.
     */
    public static ApiException forbidden() {
        return new ApiException(HttpStatus.FORBIDDEN, "forbidden", 0);
    }

    /**
     * A SuperAdmin already exists.
     */
    public static ApiException setupClosed() {
        return new ApiException(HttpStatus.CONFLICT, "setup_closed", 0);
    }

    /**
     * A custom permission with that name already exists.
     */
    public static ApiException permissionExists() {
        return new ApiException(HttpStatus.CONFLICT, "permission_exists", 0);
    }

    /**
     * A custom permission set with that name already exists (or the name is reserved).
     */
    public static ApiException templateExists() {
        return new ApiException(HttpStatus.CONFLICT, "template_exists", 0);
    }

    /**
     * Self-registration is switched off (or full).
     */
    public static ApiException registrationClosed() {
        return new ApiException(HttpStatus.FORBIDDEN, "registration_closed", 0);
    }

    public static ApiException usernameTaken() {
        return new ApiException(HttpStatus.CONFLICT, "username_taken", 0);
    }

    /**
     * Another account already uses this email address.
     */
    public static ApiException emailTaken() {
        return new ApiException(HttpStatus.CONFLICT, "email_taken", 0);
    }

    /**
     * A second factor is required of this account and it has none: only setting one up is allowed.
     */
    public static ApiException mfaSetupRequired() {
        return new ApiException(HttpStatus.FORBIDDEN, "mfa_setup_required", 0);
    }

    /**
     * The account's vault key slots changed since the client read them (a stale {@code expectedRevision}).
     */
    public static ApiException vaultConflict() {
        return new ApiException(HttpStatus.CONFLICT, "vault_conflict", 0);
    }

    /**
     * The account has a vault, so a password change must carry the new password key slot with it (otherwise the
     * vault could no longer be opened with the new password).
     */
    public static ApiException vaultSlotRequired() {
        return new ApiException(HttpStatus.BAD_REQUEST, "vault_slot_required", 0);
    }

    /**
     * The path is not served here, for example the v2 login on a server that has not been given a server id.
     */
    public static ApiException notFound() {
        return new ApiException(HttpStatus.NOT_FOUND, "not_found", 0);
    }

    /**
     * The session is not bound to an install key and this server (or this action) requires one.
     */
    public static ApiException bindingRequired() {
        return new ApiException(HttpStatus.FORBIDDEN, "binding_required", 0);
    }

    /**
     * A DPoP proof that is not acceptable for this request: wrong key for the session, used before, or no room to remember it.
     */
    public static ApiException invalidDpopProof() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "invalid_dpop_proof", 0);
    }

    public static ApiException unavailable() {
        return new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "service_unavailable", 0);
    }

    public HttpStatus status() {
        return status;
    }

    public String code() {
        return code;
    }

    public long retryAfterSeconds() {
        return retryAfterSeconds;
    }
}
