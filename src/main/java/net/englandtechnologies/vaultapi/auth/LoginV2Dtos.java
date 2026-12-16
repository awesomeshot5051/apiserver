package net.englandtechnologies.vaultapi.auth;

import java.util.List;

/**
 * Request and response bodies of the {@code /v2/auth} endpoints. Field names are the wire format. Binary values are
 * base64url without padding, as everywhere in the API.
 */
public final class LoginV2Dtos {

    private LoginV2Dtos() {
    }

    /**
     * @param username what the person typed (the server normalizes it)
     * @param schemes  the login schemes this client can speak, best first. {@code sig} is the only one served today.
     */
    public record BeginRequest(String username, List<String> schemes) {
    }

    /**
     * What the client needs to derive its key and sign. The same facts as v1 prelogin (salt and cost, real for an account
     * and a deterministic fake for a name that does not exist) plus the challenge.
     *
     * @param scheme           the scheme the server chose, {@code sig}
     * @param version          the protocol version, 1
     * @param serverId         this server's name, which is inside the signed text
     * @param username         the canonical username, which is inside the signed text
     * @param challenge        32 random bytes, good once, for this name, for {@code expiresInSeconds}
     * @param expiresInSeconds how long the challenge can be used
     */
    public record BeginResponse(boolean ok, String scheme, int version, String serverId, String username, String challenge,
                                int expiresInSeconds, String kdf, String salt, int iterations, int memoryKiB,
                                int parallelism, int kdfVersion) {
    }

    /**
     * @param username          what the person typed
     * @param challenge         the challenge from {@code begin}
     * @param signature         64 bytes, Ed25519 over the transcript of docs/LOGIN_V2_PLAN.md. The install key the session is
     *                          bound to is not a field of the body: it is the key of the DPoP proof on the request itself, which
     *                          the server has checked, and its thumbprint is part of what is signed.
     */
    public record LoginRequest(String username, String challenge, String signature) {
    }

    /**
     * A second factor typed again for an upgrade, when the account has an authenticator app.
     *
     * @param method {@code totp} or {@code recovery}
     */
    public record MfaCode(String method, String code) {
    }

    /**
     * Moves an account from the v1 login to the v2 login. The v1 proof says the password is known, the signature (made with
     * the new key over the {@code etvg-register-v2} transcript and the challenge from {@code upgrade/begin}) says the key is held.
     *
     * @param currentAuthKey the v1 proof: the auth key of the current password
     * @param publicKey      base64url, 32 bytes, the Ed25519 key derived from the same Argon2id output
     * @param challenge      base64url, 32 bytes, from {@code POST /v2/auth/upgrade/begin}
     * @param signature      base64url, 64 bytes
     * @param mfa            required when the account has an authenticator app, otherwise omitted
     */
    public record UpgradeRequest(String currentAuthKey, String publicKey, String challenge, String signature, MfaCode mfa) {
    }

    /**
     * @param scheme the scheme the account is on after the call, {@code V2_PENDING}
     */
    public record UpgradeResponse(boolean ok, String scheme) {
    }

    /**
     * @param username what the person wants to be called (the server normalizes it); the challenge is made for that name
     */
    public record RegisterBeginRequest(String username) {
    }

    /**
     * @param serverId this server's name, inside the signed text
     * @param username the canonical username, inside the signed text
     * @param challenge 32 random bytes, good once, for this name and for registering
     */
    public record RegisterBeginResponse(boolean ok, String scheme, int version, String serverId, String username, String challenge,
                                        int expiresInSeconds) {
    }

    /**
     * Creates an account that signs in with the v2 login from the start. The client chose the salt and the cost (the cost must be
     * the server's current defaults, as at the old registration), derived the key, and signed the {@code etvg-register-v2}
     * transcript with it, which proves the key is held. No auth key exists anywhere.
     *
     * @param publicKey base64url, 32 bytes
     * @param challenge base64url, 32 bytes, from {@code POST /v2/auth/register/begin} for the same username
     * @param signature base64url, 64 bytes, over the transcript of server id, username, challenge, public key, install key
     *                  thumbprint (the proof on this request, or empty), salt and cost
     */
    public record RegisterRequest(String username, String displayName, String email, String salt, int iterations, int memoryKiB,
                                  int parallelism, int version, String publicKey, String challenge, String signature) {
    }

    /**
     * An administrator creating an account on the v2 login. The same proof as {@link RegisterRequest}, plus the role and status.
     *
     * @param role   {@code USER} or {@code ADMIN}
     * @param status {@code ACTIVE} or {@code DISABLED}; omitted means ACTIVE
     */
    public record CreateUserRequest(String role, String status, String username, String displayName, String email, String salt,
                                    int iterations, int memoryKiB, int parallelism, int version, String publicKey, String challenge,
                                    String signature) {
    }
}
