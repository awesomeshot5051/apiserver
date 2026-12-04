package net.englandtechnologies.vaultapi.auth;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.HKDFParameters;

import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.Base64;

/**
 * The client's key derivation, implemented here so the {@code create-user} command can create
 * an account exactly as a client would. The desktop client must produce identical output.
 *
 * <p>Specification (login option b):</p>
 * <ol>
 * <li>{@code pw} = UTF-8 bytes of the password after Unicode NFKC normalization</li>
 * <li>{@code master} = Argon2id version 0x13 over {@code pw} with the user's salt (16 bytes),
 * iterations, memory (KiB) and parallelism from the prelogin response, 32 output bytes</li>
 * <li>{@code authKey} = HKDF-SHA256 over {@code master}, empty salt, info
 * {@code "etvg-auth-v1"}, 32 bytes. This is the only value sent to the server.</li>
 * <li>{@code encKey} = HKDF-SHA256 over {@code master}, empty salt, info
 * {@code "etvg-enc-v1"}, 32 bytes. It never leaves the client.</li>
 * </ol>
 */
public final class ClientKeyDerivation {

    public static final String AUTH_INFO = "etvg-auth-v1";
    public static final int KEY_BYTES = 32;

    private ClientKeyDerivation() {
    }

    /**
     * @return the 32-byte auth key. The caller should wipe it after use.
     */
    public static byte[] deriveAuthKey(char[] password, byte[] salt, KdfParams params) {
        String normalized = Normalizer.normalize(CharBuffer.wrap(password), Normalizer.Form.NFKC);
        byte[] pw = normalized.getBytes(StandardCharsets.UTF_8);
        byte[] master = new byte[KEY_BYTES];
        try {
            Argon2Parameters argon = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                    .withIterations(params.iterations())
                    .withMemoryAsKB(params.memoryKib())
                    .withParallelism(params.parallelism())
                    .withSalt(salt)
                    .build();
            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(argon);
            generator.generateBytes(pw, master);

            HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
            hkdf.init(new HKDFParameters(master, null, AUTH_INFO.getBytes(StandardCharsets.UTF_8)));
            byte[] authKey = new byte[KEY_BYTES];
            hkdf.generateBytes(authKey, 0, KEY_BYTES);
            return authKey;
        } finally {
            Arrays.fill(pw, (byte) 0);
            Arrays.fill(master, (byte) 0);
        }
    }

    /**
     * @return the wire form of an auth key: base64url without padding
     */
    public static String encode(byte[] key) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(key);
    }
}
