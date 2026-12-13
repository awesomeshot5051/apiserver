package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.auth.LoginTranscript.Purpose;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * The transcript a client signs to log in. The golden bytes were produced by an independent Python implementation of
 * the encoding in the class description, so this test fails if the Java and the specification ever drift apart. Every
 * field is checked to matter, the decoder is checked to be strict, and it is fuzzed.
 */
class LoginTranscriptTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final byte[] KEY = HEX.parseHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    private static final byte[] OTHER_KEY = HEX.parseHex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    private static final byte[] CHALLENGE = sequence(32);
    private static final byte[] SALT = sequence(16);
    private static final KdfParams KDF = new KdfParams(1, 3, 65536, 4);

    private static final String GOLDEN_LOGIN = "0000000d657476672d6c6f67696e2d7632000000040000000100000003736967000000106170692e6578616d706c652e7465737400000005616c69636500000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a0000000000000010000102030405060708090a0b0c0d0e0f0000000400000001000000040000000300000004000100000000000400000004";
    private static final String GOLDEN_REAUTH = "0000000e657476672d7265617574682d7632000000040000000100000003736967000000106170692e6578616d706c652e7465737400000005616c69636500000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a0000002b4141414141414141414141414141414141414141414141414141414141414141414141414141414141414100000010000102030405060708090a0b0c0d0e0f0000000400000001000000040000000300000004000100000000000400000004";
    /** What the independent signer (OpenSSL through Python) signed with the RFC 8032 test 1 key over GOLDEN_LOGIN. */
    private static final String GOLDEN_LOGIN_SIGNATURE = "dced9b4065daa6c8701aa04f3f0fe41a246647b7f2ffed3f1e0ce4f888859eed2f9ffedbb2bd10c115770543e89d1a4c227157dc7cc7135dbe4adaaec4d9ca0b";

    private static byte[] sequence(int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) i;
        }
        return bytes;
    }

    private static LoginTranscript login() {
        return new LoginTranscript(Purpose.LOGIN, 1, "sig", "api.example.test", "alice", CHALLENGE, KEY, "", SALT, KDF);
    }

    private static LoginTranscript reauth() {
        return new LoginTranscript(Purpose.REAUTH, 1, "sig", "api.example.test", "alice", CHALLENGE, KEY, "A".repeat(43), SALT, KDF);
    }

    // ------------------------------------------------------------------ golden bytes

    @Test
    void theEncodingMatchesTheIndependentGoldenBytes() {
        assertEquals(GOLDEN_LOGIN, HEX.formatHex(login().encode()));
        assertEquals(GOLDEN_REAUTH, HEX.formatHex(reauth().encode()));
    }

    @Test
    void theIndependentSignatureOverTheGoldenBytesVerifies() {
        assertTrue(Ed25519Verifier.verify(KEY, HEX.parseHex(GOLDEN_LOGIN), HEX.parseHex(GOLDEN_LOGIN_SIGNATURE)));
        assertTrue(Ed25519Verifier.verify(KEY, login().encode(), HEX.parseHex(GOLDEN_LOGIN_SIGNATURE)));
    }

    @Test
    void aLoginSignatureIsNotAReauthenticationAndTheOtherWayRound() {
        TestEd25519 signer = new TestEd25519(HEX.parseHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
        byte[] loginSignature = signer.sign(login().encode());
        assertTrue(Ed25519Verifier.verify(KEY, login().encode(), loginSignature));
        // Same fields, other label: the signature for one purpose must not verify for the other.
        LoginTranscript asReauth = new LoginTranscript(Purpose.REAUTH, 1, "sig", "api.example.test", "alice", CHALLENGE, KEY, "", SALT, KDF);
        assertFalse(Ed25519Verifier.verify(KEY, asReauth.encode(), loginSignature));
    }

    // ------------------------------------------------------------------ every field matters

    @Test
    void changingAnyFieldChangesTheBytesAndInvalidatesTheSignature() {
        TestEd25519 signer = new TestEd25519(HEX.parseHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
        LoginTranscript base = login();
        byte[] signature = signer.sign(base.encode());
        assertTrue(Ed25519Verifier.verify(KEY, base.encode(), signature));

        byte[] flippedChallenge = CHALLENGE.clone();
        flippedChallenge[7] ^= 1;
        byte[] flippedSalt = SALT.clone();
        flippedSalt[3] ^= 1;
        LoginTranscript[] variants = {
                new LoginTranscript(Purpose.REAUTH, 1, "sig", "api.example.test", "alice", CHALLENGE, KEY, "", SALT, KDF),
                new LoginTranscript(Purpose.LOGIN, 2, "sig", "api.example.test", "alice", CHALLENGE, KEY, "", SALT, KDF),
                new LoginTranscript(Purpose.LOGIN, 1, "sih", "api.example.test", "alice", CHALLENGE, KEY, "", SALT, KDF),
                new LoginTranscript(Purpose.LOGIN, 1, "sig", "api.example.tesu", "alice", CHALLENGE, KEY, "", SALT, KDF),
                new LoginTranscript(Purpose.LOGIN, 1, "sig", "api.example.test", "alicf", CHALLENGE, KEY, "", SALT, KDF),
                new LoginTranscript(Purpose.LOGIN, 1, "sig", "api.example.test", "alice", flippedChallenge, KEY, "", SALT, KDF),
                new LoginTranscript(Purpose.LOGIN, 1, "sig", "api.example.test", "alice", CHALLENGE, OTHER_KEY, "", SALT, KDF),
                new LoginTranscript(Purpose.LOGIN, 1, "sig", "api.example.test", "alice", CHALLENGE, KEY, "B".repeat(43), SALT, KDF),
                new LoginTranscript(Purpose.LOGIN, 1, "sig", "api.example.test", "alice", CHALLENGE, KEY, "", flippedSalt, KDF),
                new LoginTranscript(Purpose.LOGIN, 1, "sig", "api.example.test", "alice", CHALLENGE, KEY, "", SALT, new KdfParams(2, 3, 65536, 4)),
                new LoginTranscript(Purpose.LOGIN, 1, "sig", "api.example.test", "alice", CHALLENGE, KEY, "", SALT, new KdfParams(1, 4, 65536, 4)),
                new LoginTranscript(Purpose.LOGIN, 1, "sig", "api.example.test", "alice", CHALLENGE, KEY, "", SALT, new KdfParams(1, 3, 65537, 4)),
                new LoginTranscript(Purpose.LOGIN, 1, "sig", "api.example.test", "alice", CHALLENGE, KEY, "", SALT, new KdfParams(1, 3, 65536, 5)),
        };
        for (int i = 0; i < variants.length; i++) {
            assertFalse(Arrays.equals(base.encode(), variants[i].encode()), "variant " + i + " must encode differently");
            assertNotEquals(base, variants[i], "variant " + i);
            assertFalse(Ed25519Verifier.verify(KEY, variants[i].encode(), signature), "variant " + i + " must not verify");
        }
    }

    @Test
    void twoDifferentFieldListsNeverProduceTheSameBytes() {
        // "alice" + "x" against "alic" + "ex": the length prefixes keep field boundaries apart.
        LoginTranscript a = new LoginTranscript(Purpose.LOGIN, 1, "sig", "ab", "alicex", CHALLENGE, KEY, "", SALT, KDF);
        LoginTranscript b = new LoginTranscript(Purpose.LOGIN, 1, "sig", "abalice", "x12", CHALLENGE, KEY, "", SALT, KDF);
        assertFalse(Arrays.equals(a.encode(), b.encode()));
    }

    // ------------------------------------------------------------------ the constructor refuses bad fields

    @Test
    void theConstructorRefusesFieldsOfTheWrongSizeOrShape() {
        assertThrows(IllegalArgumentException.class, () -> new LoginTranscript(Purpose.LOGIN, 1, "sig", "s", "alice", new byte[31], KEY, "", SALT, KDF));
        assertThrows(IllegalArgumentException.class, () -> new LoginTranscript(Purpose.LOGIN, 1, "sig", "s", "alice", CHALLENGE, new byte[31], "", SALT, KDF));
        assertThrows(IllegalArgumentException.class, () -> new LoginTranscript(Purpose.LOGIN, 1, "sig", "s", "alice", CHALLENGE, KEY, "", new byte[15], KDF));
        assertThrows(IllegalArgumentException.class, () -> new LoginTranscript(Purpose.LOGIN, 1, "sig", "s", "alice", CHALLENGE, KEY, "short", SALT, KDF));
        assertThrows(IllegalArgumentException.class, () -> new LoginTranscript(Purpose.LOGIN, 1, "sig", "s", "alice", CHALLENGE, KEY, "!".repeat(43), SALT, KDF));
        assertThrows(IllegalArgumentException.class, () -> new LoginTranscript(Purpose.LOGIN, 1, "sig", "", "alice", CHALLENGE, KEY, "", SALT, KDF));
        assertThrows(IllegalArgumentException.class, () -> new LoginTranscript(Purpose.LOGIN, 1, "sig", "s", "al", CHALLENGE, KEY, "", SALT, KDF));
        assertThrows(IllegalArgumentException.class, () -> new LoginTranscript(Purpose.LOGIN, 1, "sig", "s", "a".repeat(65), CHALLENGE, KEY, "", SALT, KDF));
        assertThrows(IllegalArgumentException.class, () -> new LoginTranscript(Purpose.LOGIN, 1, "sig", "s".repeat(256), "alice", CHALLENGE, KEY, "", SALT, KDF));
        assertThrows(NullPointerException.class, () -> new LoginTranscript(null, 1, "sig", "s", "alice", CHALLENGE, KEY, "", SALT, KDF),
                "a missing purpose is a programming error, and the decoder can never pass one");
    }

    @Test
    void theTranscriptDoesNotShareItsArraysWithTheCaller() {
        byte[] challenge = CHALLENGE.clone();
        LoginTranscript transcript = new LoginTranscript(Purpose.LOGIN, 1, "sig", "s", "alice", challenge, KEY, "", SALT, KDF);
        byte[] before = transcript.encode();
        challenge[0] ^= 1;
        transcript.challenge()[1] ^= 1;
        assertArrayEquals(before, transcript.encode());
    }

    @Test
    void toStringNeverPrintsTheChallengeKeyOrSalt() {
        String text = login().toString();
        assertFalse(text.contains(HEX.formatHex(CHALLENGE)));
        assertFalse(text.contains(HEX.formatHex(KEY)));
        assertFalse(text.contains("000102"));
    }

    // ------------------------------------------------------------------ the decoder is strict

    @Test
    void decodeIsTheInverseOfEncode() {
        assertEquals(login(), LoginTranscript.decode(login().encode()));
        assertEquals(reauth(), LoginTranscript.decode(reauth().encode()));
        LoginTranscript decoded = LoginTranscript.decode(HEX.parseHex(GOLDEN_REAUTH));
        assertEquals(Purpose.REAUTH, decoded.purpose());
        assertEquals("alice", decoded.username());
        assertEquals("A".repeat(43), decoded.installThumbprint());
        assertEquals(new KdfParams(1, 3, 65536, 4), decoded.kdf());
    }

    @Test
    void decodeRefusesEveryTruncationAndEveryTrailingByte() {
        byte[] golden = login().encode();
        for (int length = 0; length < golden.length; length++) {
            final int cut = length;
            assertThrows(IllegalArgumentException.class, () -> LoginTranscript.decode(Arrays.copyOf(golden, cut)), "cut at " + cut);
        }
        assertThrows(IllegalArgumentException.class, () -> LoginTranscript.decode(Arrays.copyOf(golden, golden.length + 1)));
    }

    @Test
    void decodeRefusesAnUnknownLabelAnAddedFieldAndBadLengths() {
        byte[] golden = login().encode();
        // Another label of the same length.
        byte[] otherLabel = golden.clone();
        otherLabel[4 + 5] ^= 1;
        assertThrows(IllegalArgumentException.class, () -> LoginTranscript.decode(otherLabel));
        // An extra empty field at the end.
        byte[] extraField = Arrays.copyOf(golden, golden.length + 4);
        assertThrows(IllegalArgumentException.class, () -> LoginTranscript.decode(extraField));
        // The first length as a negative number and as a huge one.
        for (int length : new int[]{-1, Integer.MIN_VALUE, Integer.MAX_VALUE, 0x7fffff00}) {
            byte[] bad = golden.clone();
            ByteBuffer.wrap(bad).putInt(0, length);
            assertThrows(IllegalArgumentException.class, () -> LoginTranscript.decode(bad), "label length " + length);
        }
        assertThrows(IllegalArgumentException.class, () -> LoginTranscript.decode(new byte[0]));
        assertThrows(IllegalArgumentException.class, () -> LoginTranscript.decode(null), "null input");
    }

    @Test
    void decodeRefusesTextThatIsNotValidUtf8AndFixedFieldsOfTheWrongSize() {
        byte[] golden = login().encode();
        int usernameStart = indexOf(golden, "alice".getBytes(StandardCharsets.US_ASCII));
        byte[] badUtf8 = golden.clone();
        badUtf8[usernameStart] = (byte) 0xff; // never valid in UTF-8
        assertThrows(IllegalArgumentException.class, () -> LoginTranscript.decode(badUtf8));

        byte[] controlInScheme = golden.clone();
        int schemeStart = indexOf(golden, "sig".getBytes(StandardCharsets.US_ASCII));
        controlInScheme[schemeStart] = 0x0a;
        assertThrows(IllegalArgumentException.class, () -> LoginTranscript.decode(controlInScheme));
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        throw new AssertionError("not found");
    }

    // ------------------------------------------------------------------ fuzzing and properties

    /** Decoding either fails with IllegalArgumentException or yields a transcript that re-encodes to the very same bytes. */
    private static void assertDecodesSafely(byte[] input) {
        try {
            LoginTranscript decoded = LoginTranscript.decode(input);
            assertArrayEquals(input, decoded.encode(), "an accepted input must be the canonical encoding");
        } catch (IllegalArgumentException expected) {
            // the only allowed failure
        } catch (Throwable other) {
            fail("decode threw " + other + " for input " + HEX.formatHex(input));
        }
    }

    @Test
    void fuzzRandomBytesNeverCrashTheDecoder() {
        Random random = new Random(0xE7C0DEL);
        for (int i = 0; i < 40_000; i++) {
            byte[] input = new byte[random.nextInt(400)];
            random.nextBytes(input);
            assertDecodesSafely(input);
        }
    }

    @Test
    void fuzzMutatedValidTranscriptsNeverCrashTheDecoder() {
        Random random = new Random(0x51F7ED);
        byte[][] seeds = {login().encode(), reauth().encode()};
        for (int i = 0; i < 40_000; i++) {
            byte[] input = seeds[random.nextInt(seeds.length)].clone();
            int edits = 1 + random.nextInt(4);
            for (int e = 0; e < edits; e++) {
                switch (random.nextInt(5)) {
                    case 0 -> input[random.nextInt(input.length)] ^= (byte) (1 << random.nextInt(8));
                    case 1 -> input[random.nextInt(input.length)] = (byte) random.nextInt(256);
                    case 2 -> input = Arrays.copyOf(input, random.nextInt(input.length + 1));
                    case 3 -> {
                        byte[] longer = Arrays.copyOf(input, input.length + 1 + random.nextInt(8));
                        random.nextBytes(Arrays.copyOfRange(longer, input.length, longer.length));
                        input = longer;
                    }
                    default -> {
                        // Overwrite one 4 byte length with an extreme value.
                        if (input.length >= 4) {
                            int[] extremes = {-1, 0, 1, 31, 32, 33, 43, 255, 256, Integer.MAX_VALUE, Integer.MIN_VALUE};
                            ByteBuffer.wrap(input).putInt(random.nextInt(input.length - 3), extremes[random.nextInt(extremes.length)]);
                        }
                    }
                }
                if (input.length == 0) {
                    break;
                }
            }
            assertDecodesSafely(input);
        }
    }

    @Test
    void propertyEveryValidTranscriptSurvivesARoundTrip() {
        Random random = new Random(0xA11CE);
        String alphabet = "abcdefghijklmnopqrstuvwxyz0123456789._-@+";
        String thumbAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        Function<Integer, byte[]> bytes = n -> {
            byte[] b = new byte[n];
            random.nextBytes(b);
            return b;
        };
        for (int i = 0; i < 5_000; i++) {
            StringBuilder name = new StringBuilder();
            int nameLength = 3 + random.nextInt(62);
            for (int c = 0; c < nameLength; c++) {
                name.append(alphabet.charAt(random.nextInt(alphabet.length())));
            }
            StringBuilder thumb = new StringBuilder();
            if (random.nextBoolean()) {
                for (int c = 0; c < 43; c++) {
                    thumb.append(thumbAlphabet.charAt(random.nextInt(thumbAlphabet.length())));
                }
            }
            LoginTranscript original = new LoginTranscript(random.nextBoolean() ? Purpose.LOGIN : Purpose.REAUTH,
                    random.nextInt(), "sig", "server-" + random.nextInt(10_000) + ".example.test", name.toString(),
                    bytes.apply(32), bytes.apply(32), thumb.toString(), bytes.apply(16),
                    new KdfParams(random.nextInt(), random.nextInt(), random.nextInt(), random.nextInt()));
            LoginTranscript decoded = LoginTranscript.decode(original.encode());
            assertEquals(original, decoded);
            assertArrayEquals(original.encode(), decoded.encode());
        }
    }
}
