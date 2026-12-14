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
}
