package net.englandtechnologies.vaultapi.auth;

import org.bouncycastle.math.ec.rfc8032.Ed25519;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.NamedParameterSpec;

/**
 * Checks Ed25519 signatures (RFC 8032) for the v2 login and for the session proofs.
 *
 * <p>Verification uses the JDK's own EdDSA implementation, which refuses a signature whose {@code S} is not reduced
 * (the malleable form). A public key is accepted only after BouncyCastle's full validation: it must be a canonical
 * encoding of a point on the curve, in the prime order subgroup, so a small order or mixed order key (which can make a
 * signature verify for more than one message) is refused when it is registered. Both libraries are already
 * dependencies of this server. Neither method throws for bad input: a bad key or signature is simply not valid.</p>
 */
public final class Ed25519Verifier {

    public static final int PUBLIC_KEY_BYTES = 32;
    public static final int SIGNATURE_BYTES = 64;

    private Ed25519Verifier() {
    }

    /**
     * @return true if the 32 bytes are a canonical encoding of a point of the prime order subgroup of Ed25519, which is
     * what a registered public key must be
     */
    public static boolean isAcceptablePublicKey(byte[] publicKey) {
        if (publicKey == null || publicKey.length != PUBLIC_KEY_BYTES) {
            return false;
        }
        try {
            return Ed25519.validatePublicKeyFull(publicKey, 0);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * @return true only if {@code signature} is a valid Ed25519 signature of {@code message} under {@code publicKey}
     */
    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        if (message == null || signature == null || signature.length != SIGNATURE_BYTES
                || !isAcceptablePublicKey(publicKey)) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(toPublicKey(publicKey));
            verifier.update(message);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    /** Builds the JDK key from the raw 32 byte encoding (RFC 8032 section 5.1.2: y little endian, top bit is the sign of x). */
    private static PublicKey toPublicKey(byte[] raw) throws GeneralSecurityException {
        byte[] reversed = new byte[PUBLIC_KEY_BYTES];
        for (int i = 0; i < PUBLIC_KEY_BYTES; i++) {
            reversed[i] = raw[PUBLIC_KEY_BYTES - 1 - i];
        }
        boolean xOdd = (reversed[0] & 0x80) != 0;
        reversed[0] &= 0x7f;
        EdECPoint point = new EdECPoint(xOdd, new BigInteger(1, reversed));
        return KeyFactory.getInstance("Ed25519").generatePublic(new EdECPublicKeySpec(NamedParameterSpec.ED25519, point));
    }
}
