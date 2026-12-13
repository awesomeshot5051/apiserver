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
     * @param signature         64 bytes, Ed25519 over the transcript of docs/LOGIN_V2_PLAN.md
     * @param installThumbprint the thumbprint of the install key the session is to be bound to, or absent
     */
    public record LoginRequest(String username, String challenge, String signature, String installThumbprint) {
    }
}
