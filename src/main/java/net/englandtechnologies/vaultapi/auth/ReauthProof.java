package net.englandtechnologies.vaultapi.auth;

/**
 * The proof of the password that an account on the v2 scheme sends with a sensitive request, in place of {@code currentAuthKey}:
 * the challenge from {@code POST /v2/auth/reauth/begin} and an Ed25519 signature over the {@code etvg-reauth-v2} transcript.
 *
 * @param challenge base64url, 32 bytes
 * @param signature base64url, 64 bytes
 */
public record ReauthProof(String challenge, String signature) {
}
