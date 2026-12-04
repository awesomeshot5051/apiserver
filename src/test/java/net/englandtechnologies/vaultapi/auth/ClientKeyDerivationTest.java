package net.englandtechnologies.vaultapi.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The server's independent (Bouncy Castle) key derivation must produce the same keys as the
 * client's (argon2-jvm + JCA). These are the published test vectors from the login contract; the
 * client's tests check the same three.
 */
class ClientKeyDerivationTest {

    private static String key(String password, int t, int m, int p) {
        byte[] salt = new byte[16];
        for (int i = 0; i < 16; i++) {
            salt[i] = (byte) i;
        }
        byte[] key = ClientKeyDerivation.deriveAuthKey(password.toCharArray(), salt, new KdfParams(1, t, m, p));
        return ClientKeyDerivation.encode(key);
    }

    @Test
    void vector1() {
        assertEquals("UcHyPr4TPJq2ar68HuK-TZW0Jv4eSZiLETOxsNCC36Y", key("correct horse battery staple", 3, 65536, 4));
    }

    @Test
    void vector2() {
        assertEquals("VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8", key("correct horse battery staple", 1, 8192, 1));
    }

    @Test
    void vector3NormalizesUnicode() {
        assertEquals("c7bi9Cpm21y_tbC54JQ-BPCxtxWfvFmguPGI28Zpmjo",
                key("Ünïcödé Pässwörd ①", 1, 8192, 1));
    }
}
