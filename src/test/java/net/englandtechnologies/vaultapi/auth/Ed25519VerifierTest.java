package net.englandtechnologies.vaultapi.auth;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The verifier against RFC 8032 section 7.1 (tests 1 and 2), against signatures made by two other implementations (the
 * JDK and BouncyCastle here, OpenSSL for the stored vectors), and against the hostile keys and signatures an attacker
 * would try. Every hostile value was derived independently with a small Python script, not with this code.
 */
class Ed25519VerifierTest {

    private static final HexFormat HEX = HexFormat.of();

    private static byte[] hex(String text) {
        return HEX.parseHex(text);
    }

    // RFC 8032 section 7.1
    private static final byte[] T1_SEED = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    private static final byte[] T1_PUBLIC = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    private static final byte[] T1_MESSAGE = new byte[0];
    private static final byte[] T1_SIGNATURE = hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    private static final byte[] T2_SEED = hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    private static final byte[] T2_PUBLIC = hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    private static final byte[] T2_MESSAGE = hex("72");
    private static final byte[] T2_SIGNATURE = hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");

    @Test
    void theRfc8032VectorsVerify() {
        assertTrue(Ed25519Verifier.verify(T1_PUBLIC, T1_MESSAGE, T1_SIGNATURE));
        assertTrue(Ed25519Verifier.verify(T2_PUBLIC, T2_MESSAGE, T2_SIGNATURE));
        assertFalse(Ed25519Verifier.verify(T1_PUBLIC, T2_MESSAGE, T1_SIGNATURE), "a signature belongs to its message");
        assertFalse(Ed25519Verifier.verify(T2_PUBLIC, T1_MESSAGE, T1_SIGNATURE), "a signature belongs to its key");
    }

    @Test
    void theTestSignerAndTheKeyDerivationAgreeWithTheRfc() {
        TestEd25519 signer = new TestEd25519(T1_SEED);
        assertArrayEquals(T1_PUBLIC, signer.publicKey(), "BouncyCastle derives the RFC public key from the seed");
        assertArrayEquals(T1_SIGNATURE, signer.sign(T1_MESSAGE), "the JDK signer produces the RFC signature (Ed25519 is deterministic)");
        assertArrayEquals(T2_SIGNATURE, new TestEd25519(T2_SEED).sign(T2_MESSAGE));
    }

    @Test
    void aSignatureMadeByTheJdkVerifiesInBouncyCastleAndTheOtherWayRound() {
        SecureRandom random = new SecureRandom();
        for (int i = 0; i < 40; i++) {
            byte[] seed = new byte[32];
            random.nextBytes(seed);
            byte[] message = new byte[random.nextInt(300)];
            random.nextBytes(message);

            TestEd25519 jdk = new TestEd25519(seed);
            byte[] publicKey = jdk.publicKey();
            byte[] jdkSignature = jdk.sign(message);
            assertTrue(Ed25519Verifier.verify(publicKey, message, jdkSignature));
            Ed25519Signer bcVerifier = new Ed25519Signer();
            bcVerifier.init(false, new Ed25519PublicKeyParameters(publicKey, 0));
            bcVerifier.update(message, 0, message.length);
            assertTrue(bcVerifier.verifySignature(jdkSignature), "BouncyCastle accepts what the JDK signed");

            Ed25519Signer bcSigner = new Ed25519Signer();
            bcSigner.init(true, new Ed25519PrivateKeyParameters(seed, 0));
            bcSigner.update(message, 0, message.length);
            byte[] bcSignature = bcSigner.generateSignature();
            assertArrayEquals(jdkSignature, bcSignature, "both implementations produce the same bytes");
            assertTrue(Ed25519Verifier.verify(publicKey, message, bcSignature), "our verifier accepts what BouncyCastle signed");
        }
    }

    @Test
    void aChangedMessageSignatureOrKeyDoesNotVerify() {
        byte[] message = hex("72");
        for (int bit = 0; bit < 8; bit++) {
            byte[] changed = message.clone();
            changed[0] ^= (byte) (1 << bit);
            assertFalse(Ed25519Verifier.verify(T2_PUBLIC, changed, T2_SIGNATURE));
        }
        for (int i = 0; i < T2_SIGNATURE.length; i++) {
            byte[] changed = T2_SIGNATURE.clone();
            changed[i] ^= 0x01;
            assertFalse(Ed25519Verifier.verify(T2_PUBLIC, T2_MESSAGE, changed), "signature byte " + i);
        }
        for (int i = 0; i < T2_PUBLIC.length; i++) {
            byte[] changed = T2_PUBLIC.clone();
            changed[i] ^= 0x01;
            assertFalse(Ed25519Verifier.verify(changed, T2_MESSAGE, T2_SIGNATURE), "key byte " + i);
        }
    }

    @Test
    void wrongSizesAndNullsAreRefusedWithoutAnException() {
        assertFalse(Ed25519Verifier.verify(null, T2_MESSAGE, T2_SIGNATURE));
        assertFalse(Ed25519Verifier.verify(T2_PUBLIC, null, T2_SIGNATURE));
        assertFalse(Ed25519Verifier.verify(T2_PUBLIC, T2_MESSAGE, null));
        assertFalse(Ed25519Verifier.verify(Arrays.copyOf(T2_PUBLIC, 31), T2_MESSAGE, T2_SIGNATURE));
        assertFalse(Ed25519Verifier.verify(Arrays.copyOf(T2_PUBLIC, 33), T2_MESSAGE, T2_SIGNATURE));
        assertFalse(Ed25519Verifier.verify(T2_PUBLIC, T2_MESSAGE, new byte[0]));
        assertFalse(Ed25519Verifier.verify(T2_PUBLIC, T2_MESSAGE, Arrays.copyOf(T2_SIGNATURE, 63)));
        assertFalse(Ed25519Verifier.verify(T2_PUBLIC, T2_MESSAGE, Arrays.copyOf(T2_SIGNATURE, 65)));
        assertFalse(Ed25519Verifier.verify(T2_PUBLIC, T2_MESSAGE, new byte[64]), "an all-zero signature");
    }

    @Test
    void aSignatureWithAnUnreducedSIsRefused() {
        // S + L, a different encoding of the same signature (RFC 8032 section 5.1.7 requires S < L).
        byte[] malleated = hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901554c8c7872aa064e049dbb3013fbf29380d25bf5f0595bbe24655141438e7a101b");
        assertTrue(Ed25519Verifier.verify(T1_PUBLIC, T1_MESSAGE, T1_SIGNATURE), "the original is valid");
        assertFalse(Ed25519Verifier.verify(T1_PUBLIC, T1_MESSAGE, malleated), "the malleated form must not be");
    }

    @Test
    void realKeysAreAcceptableForRegistration() {
        assertTrue(Ed25519Verifier.isAcceptablePublicKey(T1_PUBLIC));
        assertTrue(Ed25519Verifier.isAcceptablePublicKey(T2_PUBLIC));
        SecureRandom random = new SecureRandom();
        for (int i = 0; i < 20; i++) {
            byte[] seed = new byte[32];
            random.nextBytes(seed);
            assertTrue(Ed25519Verifier.isAcceptablePublicKey(new TestEd25519(seed).publicKey()));
        }
    }

    @Test
    void hostileKeysAreRefusedForRegistrationAndNeverVerify() {
        String[][] hostile = {
                {"the identity point (order 1)", "0100000000000000000000000000000000000000000000000000000000000000"},
                {"the point of order 2", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
                {"a point of order 4 (y = 0)", "0000000000000000000000000000000000000000000000000000000000000000"},
                {"a point of order 8", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"},
                {"a valid point plus an order 8 point (mixed order)", "98519eadf35b995233b51b5cd23e9cc5a28b639b5a4af0ec903cb960d81b7819"},
                {"a non-canonical encoding (y = p)", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
                {"a y that is on no point of the curve", "0200000000000000000000000000000000000000000000000000000000000000"},
        };
        for (String[] item : hostile) {
            byte[] key = hex(item[1]);
            assertFalse(Ed25519Verifier.isAcceptablePublicKey(key), item[0] + " must not be registrable");
            assertFalse(Ed25519Verifier.verify(key, T1_MESSAGE, T1_SIGNATURE), item[0] + " must never verify");
            assertFalse(Ed25519Verifier.verify(key, T1_MESSAGE, new byte[64]), item[0] + " must never verify the zero signature");
        }
        assertFalse(Ed25519Verifier.isAcceptablePublicKey(null));
        assertFalse(Ed25519Verifier.isAcceptablePublicKey(new byte[31]));
        assertFalse(Ed25519Verifier.isAcceptablePublicKey(new byte[33]));
    }
}
