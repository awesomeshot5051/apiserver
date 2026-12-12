package net.englandtechnologies.vaultapi.support;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * A software authenticator for tests: what a phone, a laptop or a security key does during a WebAuthn
 * ceremony, with an ES256 key pair and the "none" attestation format. It builds the same bytes a browser
 * would hand to the server, so the server's verification (done by the Yubico library) is exercised for real.
 */
public final class SoftPasskey {

    private final String rpId;
    private final String origin;
    private final KeyPair keys;
    private final byte[] credentialId = new byte[32];
    private byte[] userHandle;
    private int counter = 0;

    public SoftPasskey(String rpId, String origin) {
        this.rpId = rpId;
        this.origin = origin;
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            this.keys = generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        new SecureRandom().nextBytes(credentialId);
    }

    public static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static byte[] unb64(String text) {
        return Base64.getUrlDecoder().decode(text);
    }

    public String credentialIdText() {
        return b64(credentialId);
    }

    /** Answers a create() call. {@code origin} defaults to the real one; pass another to simulate a phishing page. */
    public String register(String challenge, String userHandleText) {
        return register(challenge, userHandleText, origin);
    }

    public String register(String challenge, String userHandleText, String clientOrigin) {
        this.userHandle = unb64(userHandleText);
        byte[] clientData = clientData("webauthn.create", challenge, clientOrigin);

        ByteArrayOutputStream authData = new ByteArrayOutputStream();
        authData.writeBytes(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
        authData.write(0x45); // user present, user verified, attested credential data
        authData.writeBytes(ByteBuffer.allocate(4).putInt(counter).array());
        authData.writeBytes(new byte[16]); // aaguid
        authData.writeBytes(ByteBuffer.allocate(2).putShort((short) credentialId.length).array());
        authData.writeBytes(credentialId);
        authData.writeBytes(coseKey());

        ByteArrayOutputStream attestation = new ByteArrayOutputStream();
        attestation.write(0xA3); // map of 3
        text(attestation, "fmt");
        text(attestation, "none");
        text(attestation, "attStmt");
        attestation.write(0xA0); // empty map
        text(attestation, "authData");
        bytes(attestation, authData.toByteArray());

        return "{\"id\":\"" + b64(credentialId) + "\",\"rawId\":\"" + b64(credentialId) + "\",\"type\":\"public-key\","
                + "\"response\":{\"attestationObject\":\"" + b64(attestation.toByteArray()) + "\",\"clientDataJSON\":\""
                + b64(clientData) + "\"},\"clientExtensionResults\":{}}";
    }

    /** Answers a get() call and counts up the signature counter, like a real authenticator. */
    public String assertion(String challenge) {
        return assertion(challenge, ++counter, origin, keys);
    }

    /** Answers with a chosen counter value (to simulate a cloned authenticator). */
    public String assertionWithCounter(String challenge, int counterValue) {
        return assertion(challenge, counterValue, origin, keys);
    }

    public String assertionFromOrigin(String challenge, String clientOrigin) {
        return assertion(challenge, ++counter, clientOrigin, keys);
    }

    /** Answers with a signature made by a different key: someone who does not have the passkey. */
    public String assertionSignedByAnotherKey(String challenge) {
        return assertion(challenge, ++counter, origin, new SoftPasskey(rpId, origin).keys);
    }

    private String assertion(String challenge, int counterValue, String clientOrigin, KeyPair signer) {
        byte[] clientData = clientData("webauthn.get", challenge, clientOrigin);
        ByteArrayOutputStream authData = new ByteArrayOutputStream();
        authData.writeBytes(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
        authData.write(0x05); // user present, user verified
        authData.writeBytes(ByteBuffer.allocate(4).putInt(counterValue).array());
        try {
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(signer.getPrivate());
            signature.update(authData.toByteArray());
            signature.update(sha256(clientData));
            return "{\"id\":\"" + b64(credentialId) + "\",\"rawId\":\"" + b64(credentialId) + "\",\"type\":\"public-key\","
                    + "\"response\":{\"authenticatorData\":\"" + b64(authData.toByteArray()) + "\",\"clientDataJSON\":\""
                    + b64(clientData) + "\",\"signature\":\"" + b64(signature.sign()) + "\",\"userHandle\":\""
                    + b64(userHandle) + "\"},\"clientExtensionResults\":{}}";
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] clientData(String type, String challenge, String clientOrigin) {
        return ("{\"type\":\"" + type + "\",\"challenge\":\"" + challenge + "\",\"origin\":\"" + clientOrigin
                + "\",\"crossOrigin\":false}").getBytes(StandardCharsets.UTF_8);
    }

    /** The public key as a COSE_Key map (EC2, ES256, P-256). */
    private byte[] coseKey() {
        ECPublicKey key = (ECPublicKey) keys.getPublic();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xA5);
        out.write(0x01); out.write(0x02);       // kty: EC2
        out.write(0x03); out.write(0x26);       // alg: -7 (ES256)
        out.write(0x20); out.write(0x01);       // crv: P-256
        out.write(0x21); bytes(out, fixed32(key.getW().getAffineX()));
        out.write(0x22); bytes(out, fixed32(key.getW().getAffineY()));
        return out.toByteArray();
    }

    private static byte[] fixed32(java.math.BigInteger value) {
        byte[] raw = value.toByteArray();
        if (raw.length == 32) {
            return raw;
        }
        byte[] out = new byte[32];
        if (raw.length > 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    private static void text(ByteArrayOutputStream out, String value) {
        byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
        header(out, 0x60, utf8.length);
        out.writeBytes(utf8);
    }

    private static void bytes(ByteArrayOutputStream out, byte[] value) {
        header(out, 0x40, value.length);
        out.writeBytes(value);
    }

    private static void header(ByteArrayOutputStream out, int major, int length) {
        if (length < 24) {
            out.write(major | length);
        } else if (length < 256) {
            out.write(major | 24);
            out.write(length);
        } else {
            out.write(major | 25);
            out.write(length >> 8);
            out.write(length & 0xff);
        }
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String toString() {
        return "SoftPasskey[" + Arrays.hashCode(credentialId) + "]";
    }
}
