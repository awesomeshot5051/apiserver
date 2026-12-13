package net.englandtechnologies.vaultapi.mfa;

import net.englandtechnologies.vaultapi.auth.ServerSecrets;
import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RecoveryCodesAndSecretBoxTest {

    private static ServerSecrets secrets(byte fill) {
        byte[] master = new byte[48];
        java.util.Arrays.fill(master, fill);
        return new ServerSecrets(new VaultProperties(null, null,
                new VaultProperties.Security(Base64.getEncoder().encodeToString(master)), null, null, null, null, null, null, null, null));
    }

    @Test
    void generatesTenDistinctCodesInTheShownFormat() {
        List<String> codes = RecoveryCodes.generate(new SecureRandom());
        assertEquals(RecoveryCodes.COUNT, codes.size());
        assertEquals(RecoveryCodes.COUNT, new HashSet<>(codes).size());
        for (String code : codes) {
            assertTrue(code.matches("[a-z2-9]{5}-[a-z2-9]{5}"), code);
            assertFalse(code.matches(".*[ilo01].*"), "no look-alike characters: " + code);
            assertNotNull(RecoveryCodes.normalize(code));
        }
    }

    @Test
    void normalizingIgnoresCaseDashesAndSpacesAndRejectsAnythingElse() {
        assertEquals("abcdefghjk", RecoveryCodes.normalize("ABCDE-FGHJK"));
        assertEquals("abcdefghjk", RecoveryCodes.normalize(" abcde fghjk "));
        assertEquals("abcdefghjk", RecoveryCodes.normalize("abcdefghjk"));
        assertNull(RecoveryCodes.normalize(null));
        assertNull(RecoveryCodes.normalize("abcde-fghj"), "too short");
        assertNull(RecoveryCodes.normalize("abcde-fghjkm"), "too long");
        assertNull(RecoveryCodes.normalize("abcde-fghj0"), "0 is not in the alphabet");
        assertNull(RecoveryCodes.normalize("x".repeat(500)));
    }

    @Test
    void aSealedValueOpensForItsOwnerOnly() {
        SecretBox box = new SecretBox(secrets((byte) 7), new SecureRandom());
        byte[] secret = "twenty-byte-secret!!".getBytes();
        byte[] sealed = box.seal("user-1", secret);
        assertArrayEquals(secret, box.open("user-1", sealed));
        assertThrows(IllegalStateException.class, () -> box.open("user-2", sealed), "another account's id");
        assertFalse(new String(sealed, java.nio.charset.StandardCharsets.ISO_8859_1).contains("twenty-byte"), "not stored in the clear");
    }

    @Test
    void sealingTwiceGivesDifferentBytesAndTamperingIsDetected() {
        SecretBox box = new SecretBox(secrets((byte) 7), new SecureRandom());
        byte[] secret = new byte[20];
        byte[] one = box.seal("u", secret);
        byte[] two = box.seal("u", secret);
        assertFalse(java.util.Arrays.equals(one, two), "a fresh nonce each time");
        one[one.length - 1] ^= 1;
        assertThrows(IllegalStateException.class, () -> box.open("u", one));
        assertThrows(IllegalStateException.class, () -> box.open("u", new byte[5]));
    }

    @Test
    void aDifferentServerSecretCannotOpenIt() {
        byte[] sealed = new SecretBox(secrets((byte) 7), new SecureRandom()).seal("u", new byte[20]);
        assertThrows(IllegalStateException.class, () -> new SecretBox(secrets((byte) 8), new SecureRandom()).open("u", sealed));
    }

    @Test
    void recoveryCodeHashesAreKeyedAndPerAccount() {
        ServerSecrets a = secrets((byte) 1);
        assertArrayEquals(a.recoveryCodeHash("u1", "abcdefghjk"), a.recoveryCodeHash("u1", "abcdefghjk"));
        assertFalse(java.util.Arrays.equals(a.recoveryCodeHash("u1", "abcdefghjk"), a.recoveryCodeHash("u2", "abcdefghjk")));
        assertFalse(java.util.Arrays.equals(a.recoveryCodeHash("u1", "abcdefghjk"), secrets((byte) 2).recoveryCodeHash("u1", "abcdefghjk")));
        assertEquals(32, a.userHandle("u1").length);
    }
}
