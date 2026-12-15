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
    /** The label of the v2 login key (docs/CRYPTO.md): HKDF over the same master as {@code authKey}. */
    public static final String SIGN_INFO = "etvg-sign-v2";
    public static final int KEY_BYTES = 32;

    private ClientKeyDerivation() {
    }

    /**
     * @return the 32-byte auth key. The caller should wipe it after use.
     */
    public static byte[] deriveAuthKey(char[] password, byte[] salt, KdfParams params) {
        return derive(password, salt, params, AUTH_INFO);
    }

    /**
     * The public key of the v2 login: HKDF-SHA256 over the same Argon2id master, info {@code etvg-sign-v2}, is the seed of an
     * Ed25519 key, and this is its public half. A command that creates an account on the server host uses it so the account
     * is a v2 account from the start; it never stores or keeps the seed.
     *
     * @return the 32-byte public key
     */
    public static byte[] deriveSignPublicKey(char[] password, byte[] salt, KdfParams params) {
        byte[] seed = derive(password, salt, params, SIGN_INFO);
        try {
            return new org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded();
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    private static byte[] derive(char[] password, byte[] salt, KdfParams params, String info) {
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
            hkdf.init(new HKDFParameters(master, null, info.getBytes(StandardCharsets.UTF_8)));
            byte[] out = new byte[KEY_BYTES];
            hkdf.generateBytes(out, 0, KEY_BYTES);
            return out;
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
