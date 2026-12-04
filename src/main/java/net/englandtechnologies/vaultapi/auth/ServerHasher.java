package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Hashes and verifies the client's auth value with Argon2id.
 *
 * <p>The input is the base64url text of the 32-byte auth value, never the password. The stored
 * form is a standard PHC string ({@code $argon2id$v=19$m=...,t=...,p=...$salt$hash}) that carries
 * its own salt and parameters, so no separate salt column is needed. Comparison inside the
 * library is constant time.</p>
 */
@Component
public class ServerHasher {

    private static final Pattern PARAMS = Pattern.compile("^\\$argon2id\\$v=19\\$m=(\\d+),t=(\\d+),p=(\\d+)\\$");

    private final Argon2PasswordEncoder encoder;
    private final int memoryKib;
    private final int iterations;
    private final int parallelism;
    private final String dummyHash;

    public ServerHasher(VaultProperties properties, SecureRandom random) {
        VaultProperties.Verifier v = properties.verifier();
        this.memoryKib = v.memoryKib();
        this.iterations = v.iterations();
        this.parallelism = v.parallelism();
        this.encoder = new Argon2PasswordEncoder(16, 32, parallelism, memoryKib, iterations);

        // A real hash made with the current parameters. Login checks the submitted value against
        // this when the account does not exist, so unknown users cost the same time as known ones.
        byte[] junk = new byte[32];
        random.nextBytes(junk);
        this.dummyHash = encoder.encode(Base64.getUrlEncoder().withoutPadding().encodeToString(junk));
    }

    public String hash(String authKeyBase64Url) {
        return encoder.encode(authKeyBase64Url);
    }

    public boolean verify(String authKeyBase64Url, String storedHash) {
        try {
            return encoder.matches(authKeyBase64Url, storedHash);
        } catch (RuntimeException e) {
            // A malformed stored hash must never throw into the login path.
            return false;
        }
    }

    /**
     * @return a valid hash of a random value, for timing-equal checks of unknown accounts
     */
    public String dummyHash() {
        return dummyHash;
    }

    /**
     * @return true if the stored hash was made with different parameters than the current
     * configuration, so it should be re-hashed after the next successful login
     */
    public boolean needsRehash(String storedHash) {
        Matcher m = PARAMS.matcher(storedHash == null ? "" : storedHash);
        if (!m.find()) {
            return true;
        }
        return Integer.parseInt(m.group(1)) != memoryKib
                || Integer.parseInt(m.group(2)) != iterations
                || Integer.parseInt(m.group(3)) != parallelism;
    }
}
