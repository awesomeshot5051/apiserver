package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;

/**
 * Keys derived from the one configured server secret. Each purpose gets its own subkey, so a
 * value computed for one purpose can never be reused for another.
 */
@Component
public class ServerSecrets {

    private final byte[] usernameHashKey;
    private final byte[] fakeSaltKey;
    private final byte[] fakeProfileKey;
    private final byte[] mfaSecretKey;
    private final byte[] recoveryCodeKey;
    private final byte[] emailCodeKey;
    private final byte[] userHandleKey;
    private final byte[] dpopNonceKey;
    private final byte[] passkeyCodeKey;

    public ServerSecrets(VaultProperties properties) {
        String configured = properties.security().serverSecret();
        if (configured == null || configured.isBlank()) {
            throw new IllegalStateException("Missing required setting: vault.security.server-secret");
        }
        byte[] master;
        try {
            master = Base64.getDecoder().decode(configured.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("vault.security.server-secret must be base64 text");
        }
        if (master.length < 32) {
            throw new IllegalStateException("vault.security.server-secret must decode to at least 32 bytes");
        }
        this.usernameHashKey = hmac(master, "etvg-subkey-v1:attempt-username");
        this.fakeSaltKey = hmac(master, "etvg-subkey-v1:prelogin-salt");
        this.fakeProfileKey = hmac(master, "etvg-subkey-v1:prelogin-profile");
        this.mfaSecretKey = hmac(master, "etvg-subkey-v1:mfa-secret-encryption");
        this.recoveryCodeKey = hmac(master, "etvg-subkey-v1:recovery-code-hash");
        this.emailCodeKey = hmac(master, "etvg-subkey-v1:email-code-hash");
        this.userHandleKey = hmac(master, "etvg-subkey-v1:webauthn-user-handle");
        this.dpopNonceKey = hmac(master, "etvg-subkey-v1:dpop-nonce");
        this.passkeyCodeKey = hmac(master, "etvg-subkey-v1:passkey-user-code");
        Arrays.fill(master, (byte) 0);
    }

    /**
     * The 32-byte key that encrypts authenticator-app secrets at rest.
     * Changing the server secret makes stored authenticator secrets unreadable, so keep it stable.
     */
    public byte[] mfaSecretKey() {
        return mfaSecretKey.clone();
    }

    /**
     * Keyed hash of a recovery code. The codes themselves are never stored.
     */
    public byte[] recoveryCodeHash(String userId, String normalizedCode) {
        return hmac(recoveryCodeKey, userId + ":" + normalizedCode);
    }

    /**
     * Keyed hash of a mailed verification code.
     */
    public byte[] emailCodeHash(String userId, String email, String code) {
        return hmac(emailCodeKey, userId + ":" + email + ":" + code);
    }

    /**
     * The WebAuthn user handle of an account: 32 bytes that identify it to an authenticator without
     * revealing anything about it (not the username, not the id).
     */
    public byte[] userHandle(String userId) {
        return hmac(userHandleKey, userId);
    }

    /**
     * Keyed MAC (HMAC-SHA-256) over {@code data} with the subkey of the DPoP server nonce, so a nonce cannot be made without the
     * server secret and the subkey cannot be used for anything else.
     */
    public byte[] dpopNonceMac(byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(dpopNonceKey, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    /**
     * Keyed hash of the short code a person types to approve a passkey sign-in. The code is only about 40 bits, so a plain hash in the
     * database could be searched; with this key it cannot be tested without the server secret. A subkey of its own, derived the same way
     * as the others, so nothing else can be computed with it.
     */
    public byte[] passkeyCodeHash(String normalizedCode) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(passkeyCodeKey, "HmacSHA256"));
            return mac.doFinal(normalizedCode.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    /**
     * Keyed hash of a canonical username, stored in login_attempts instead of the name itself,
     * so that table is not a list of valid or guessed usernames.
     */
    public byte[] usernameHash(String canonicalUsername) {
        return hmac(usernameHashKey, canonicalUsername);
    }

    /**
     * The 16-byte salt returned for a username that does not exist. It is a pure function of
     * the name, so asking twice gives the same answer, exactly like a real account.
     */
    public byte[] fakeSalt(String canonicalUsername) {
        return Arrays.copyOf(hmac(fakeSaltKey, canonicalUsername), 16);
    }

    /**
     * A stable pseudo-random number for a username, used to choose which existing parameter
     * set a fake response shows.
     */
    public int fakeProfileIndex(String canonicalUsername) {
        byte[] h = hmac(fakeProfileKey, canonicalUsername);
        return ((h[0] & 0x7f) << 24) | ((h[1] & 0xff) << 16) | ((h[2] & 0xff) << 8) | (h[3] & 0xff);
    }

    private static byte[] hmac(byte[] key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }
}
