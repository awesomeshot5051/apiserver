package net.englandtechnologies.vaultapi.auth;

import java.util.List;

/**
 * Request and response bodies of the /v1 endpoints. Field names are the wire format.
 */
public final class AuthDtos {

    private AuthDtos() {
    }

    public record PreloginRequest(String username) {
    }

    /**
     * @param kdf         always {@code argon2id}
     * @param salt        base64url, 16 bytes
     * @param iterations  Argon2 time cost
     * @param memoryKiB   Argon2 memory cost in KiB
     * @param parallelism Argon2 lanes
     * @param version     parameter set version
     */
    public record PreloginResponse(String kdf, String salt, int iterations, int memoryKiB, int parallelism, int version) {
    }

    /**
     * @param username the name as typed
     * @param authKey  base64url, 32 bytes, derived on the client. Never the password.
     */
    public record LoginRequest(String username, String authKey) {
    }

    /**
     * @param username the canonical (normalized) login name
     * @param role {@code USER}, {@code ADMIN} or {@code SUPERADMIN}. A hint for the UI only.
     * @param mfaSetupRequired a second factor is required of this account and it has none: the server refuses
     *                         everything except setting one up (and changing the password) until it does
     */
    public record UserInfo(String id, String username, String displayName, boolean mustChangePassword,
                           String role, boolean mfaSetupRequired) {
        public UserInfo(String id, String username, String displayName, boolean mustChangePassword, String role) {
            this(id, username, displayName, mustChangePassword, role, false);
        }
    }

    /**
     * @param token              opaque session token, shown to the client only here
     * @param expiresAt          end of the session in epoch milliseconds (the absolute limit)
     * @param idleTimeoutSeconds the session ends this long after the last keepalive
     * @param allowedActions     a hint for the UI only. The server enforces on every request.
     */
    public record LoginResponse(boolean ok, String token, long expiresAt, int idleTimeoutSeconds, UserInfo user,
                                List<String> allowedActions) implements LoginOutcome {
    }

    /**
     * What a login request can end in: a session, or the demand for a second factor first.
     */
    public interface LoginOutcome {
    }

    /**
     * The key was right but the account has a second factor. No session exists yet.
     *
     * @param mfaToken         opaque, single purpose; proves the first step to the second-factor endpoints
     * @param expiresInSeconds how long the token is good for
     * @param methods          what can be used now: {@code totp}, {@code recovery}, {@code passkey}
     */
    public record MfaRequiredResponse(boolean ok, boolean mfaRequired, String mfaToken, int expiresInSeconds,
                                      List<String> methods) implements LoginOutcome {
    }

    public record KeepaliveResponse(boolean ok, long expiresAt, int idleTimeoutSeconds, List<String> allowedActions) {
    }

    public record OkResponse(boolean ok) {
    }

    public record HealthResponse(String status) {
    }
}
