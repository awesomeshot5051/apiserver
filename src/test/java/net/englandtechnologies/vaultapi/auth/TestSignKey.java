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

/**
 * What a v2 client does with the password, for the tests: the same Argon2id as v1 (docs/API.md section 3.1), then HKDF with
 * the new label {@code etvg-sign-v2}, which gives the 32 byte seed of the account's Ed25519 key. The server never does this
 * (it only stores public keys), so it lives in test code. The real client implementation arrives in step I7 and is
 * cross-checked against this and against Python.
 */
final class TestSignKey {

    static final String SIGN_INFO = "etvg-sign-v2";

    private TestSignKey() {
    }

    static byte[] seed(char[] password, byte[] salt, KdfParams params) {
        byte[] pw = Normalizer.normalize(CharBuffer.wrap(password), Normalizer.Form.NFKC).getBytes(StandardCharsets.UTF_8);
        byte[] master = new byte[32];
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
            hkdf.init(new HKDFParameters(master, null, SIGN_INFO.getBytes(StandardCharsets.US_ASCII)));
            byte[] seed = new byte[32];
            hkdf.generateBytes(seed, 0, 32);
            return seed;
        } finally {
            Arrays.fill(pw, (byte) 0);
            Arrays.fill(master, (byte) 0);
        }
    }
}
