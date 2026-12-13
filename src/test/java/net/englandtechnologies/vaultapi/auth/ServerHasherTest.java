package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ServerHasherTest {

    private final ServerHasher hasher = new ServerHasher(
            new VaultProperties(null, null, null, null, new VaultProperties.Verifier(1, 8192, 1), null, null, null, null, null, null),
            new SecureRandom());
    private static final String KEY = "VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8";

    @Test
    void verifiesTheKeyItHashed() {
        String stored = hasher.hash(KEY);
        assertTrue(stored.startsWith("$argon2id$"));
        assertTrue(hasher.verify(KEY, stored));
    }

    @Test
    void refusesAnyOtherKey() {
        String stored = hasher.hash(KEY);
        assertFalse(hasher.verify(KEY.substring(0, 42) + "A", stored));
        assertFalse(hasher.verify("", stored));
    }

    @Test
    void thePlainKeyIsNeverInTheStoredHash() {
        assertFalse(hasher.hash(KEY).contains(KEY));
    }

    @Test
    void everyHashUsesAFreshSalt() {
        assertNotEquals(hasher.hash(KEY), hasher.hash(KEY));
    }

    @Test
    void theDummyHashNeverVerifiesARealKey() {
        assertFalse(hasher.verify(KEY, hasher.dummyHash()));
    }

    @Test
    void aHashWithOlderParametersNeedsRehashing() {
        ServerHasher stronger = new ServerHasher(
                new VaultProperties(null, null, null, null, new VaultProperties.Verifier(2, 16384, 1), null, null, null, null, null, null),
                new SecureRandom());
        assertTrue(stronger.needsRehash(hasher.hash(KEY)));
        assertFalse(hasher.needsRehash(hasher.hash(KEY)));
    }
}
