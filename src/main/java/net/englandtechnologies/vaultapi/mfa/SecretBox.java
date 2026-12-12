package net.englandtechnologies.vaultapi.mfa;

import net.englandtechnologies.vaultapi.auth.ServerSecrets;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Encrypts the few values the server must be able to read back (authenticator-app secrets) with
 * AES-256-GCM. The key comes from the server secret, so a copy of the database alone does not reveal
 * them. The owner's id is bound in as associated data, so a value cannot be moved to another account.
 *
 * <p>Layout: one version byte, a 12 byte random nonce, then the ciphertext with its 16 byte tag.</p>
 */
@Component
public class SecretBox {

    private static final byte VERSION = 1;
    private static final int NONCE_BYTES = 12;

    private final SecretKeySpec key;
    private final SecureRandom random;

    public SecretBox(ServerSecrets secrets, SecureRandom random) {
        this.key = new SecretKeySpec(secrets.mfaSecretKey(), "AES");
        this.random = random;
    }

    public byte[] seal(String ownerId, byte[] plain) {
        try {
            byte[] nonce = new byte[NONCE_BYTES];
            random.nextBytes(nonce);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
            cipher.updateAAD(ownerId.getBytes(StandardCharsets.UTF_8));
            byte[] encrypted = cipher.doFinal(plain);
            byte[] out = new byte[1 + NONCE_BYTES + encrypted.length];
            out[0] = VERSION;
            System.arraycopy(nonce, 0, out, 1, NONCE_BYTES);
            System.arraycopy(encrypted, 0, out, 1 + NONCE_BYTES, encrypted.length);
            return out;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Encryption failed", e);
        }
    }

    /**
     * @throws IllegalStateException if the value was not sealed for this owner with this server secret
     */
    public byte[] open(String ownerId, byte[] sealed) {
        if (sealed == null || sealed.length < 1 + NONCE_BYTES + 16 || sealed[0] != VERSION) {
            throw new IllegalStateException("Unreadable sealed value");
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, Arrays.copyOfRange(sealed, 1, 1 + NONCE_BYTES)));
            cipher.updateAAD(ownerId.getBytes(StandardCharsets.UTF_8));
            return cipher.doFinal(sealed, 1 + NONCE_BYTES, sealed.length - 1 - NONCE_BYTES);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Unreadable sealed value", e);
        }
    }
}
