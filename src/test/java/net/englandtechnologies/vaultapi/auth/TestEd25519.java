package net.englandtechnologies.vaultapi.auth;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.NamedParameterSpec;

/**
 * Signs like a client would, for the tests. The seed becomes a JDK private key (the signer) and BouncyCastle derives the
 * public key from the same seed, so the signing and the key derivation are two different implementations.
 */
public final class TestEd25519 {

    private final byte[] seed;

    public TestEd25519(byte[] seed) {
        this.seed = seed.clone();
    }

    public byte[] publicKey() {
        return new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded();
    }

    public byte[] sign(byte[] message) {
        try {
            PrivateKey key = KeyFactory.getInstance("Ed25519")
                    .generatePrivate(new EdECPrivateKeySpec(NamedParameterSpec.ED25519, seed));
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(key);
            signer.update(message);
            return signer.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
