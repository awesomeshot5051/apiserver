package net.englandtechnologies.vaultapi.auth;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * The exact bytes a client signs to log in with the v2 protocol (docs/LOGIN_V2_PLAN.md, section 8, step I2).
 *
 * <p>The encoding is the one the vault format already uses for associated data (docs/CRYPTO.md, section 3): a label
 * that names the purpose, then every field, each with a 4 byte big endian length in front, so two different field
 * lists can never produce the same bytes. The label is the first field. Fields, in order:</p>
 * <ol>
 * <li>label: {@code etvg-login-v2} for a login, {@code etvg-reauth-v2} for proving the password again,
 * {@code etvg-register-v2} for the new key proving it is held when it is registered</li>
 * <li>protocol version, 4 bytes big endian, 1 for this protocol</li>
 * <li>scheme, ASCII, {@code sig}</li>
 * <li>server id, UTF-8, the configured {@code vault.security.server-id}</li>
 * <li>canonical username, UTF-8</li>
 * <li>challenge, 32 bytes, chosen by the server for this one exchange</li>
 * <li>public key, 32 bytes, the Ed25519 key the signature is checked with</li>
 * <li>install key thumbprint, ASCII, 43 characters or empty when the session is not bound</li>
 * <li>KDF salt, 16 bytes</li>
 * <li>KDF version, iterations, memory in KiB and parallelism, 4 bytes big endian each</li>
 * </ol>
 *
 * <p>Both purposes use the same fields under different labels, so a signature made for one can never verify as the
 * other. The class is immutable. {@link #decode} is the strict inverse of {@link #encode}: it accepts exactly what
 * {@code encode} produces and nothing else.</p>
 */
public final class LoginTranscript {

    /** Which proof a transcript is for. The label is what keeps the purposes apart. */
    public enum Purpose {
        LOGIN("etvg-login-v2"),
        REAUTH("etvg-reauth-v2"),
        /** The new key signs this to prove it is held when it is registered (upgrade, password change). */
        REGISTER("etvg-register-v2");

        private final String label;

        Purpose(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }

        static Purpose fromLabel(String label) {
            for (Purpose purpose : values()) {
                if (purpose.label.equals(label)) {
                    return purpose;
                }
            }
            throw new IllegalArgumentException("unknown transcript label");
        }
    }

    public static final int PROTOCOL_VERSION = 1;
    public static final String SCHEME_SIG = "sig";
    public static final int CHALLENGE_BYTES = 32;
    public static final int PUBLIC_KEY_BYTES = 32;
    public static final int SALT_BYTES = 16;
    /** A base64url SHA-256 thumbprint without padding. */
    public static final int THUMBPRINT_CHARS = 43;
    public static final int MAX_SERVER_ID_BYTES = 255;

    private static final int FIELDS_AFTER_LABEL = 12;

    private final Purpose purpose;
    private final int protocolVersion;
    private final String scheme;
    private final String serverId;
    private final String username;
    private final byte[] challenge;
    private final byte[] publicKey;
    private final String installThumbprint;
    private final byte[] kdfSalt;
    private final KdfParams kdf;

    /**
     * @param installThumbprint the thumbprint of the key the session is bound to, or the empty string
     * @throws IllegalArgumentException if a field has the wrong size or shape
     */
    public LoginTranscript(Purpose purpose, int protocolVersion, String scheme, String serverId, String username,
                           byte[] challenge, byte[] publicKey, String installThumbprint, byte[] kdfSalt, KdfParams kdf) {
        this.purpose = Objects.requireNonNull(purpose, "purpose");
        this.protocolVersion = protocolVersion;
        this.scheme = requireAscii(scheme, 1, 16, "scheme");
        this.serverId = requireUtf8(serverId, 1, MAX_SERVER_ID_BYTES, MAX_SERVER_ID_BYTES, "server id");
        this.username = requireUtf8(username, UsernameNormalizer.MIN_LENGTH, UsernameNormalizer.MAX_LENGTH,
                UsernameNormalizer.MAX_LENGTH * 4, "username");
        this.challenge = requireLength(challenge, CHALLENGE_BYTES, "challenge");
        this.publicKey = requireLength(publicKey, PUBLIC_KEY_BYTES, "public key");
        this.installThumbprint = Objects.requireNonNull(installThumbprint, "install thumbprint");
        if (!installThumbprint.isEmpty() && !isThumbprint(installThumbprint)) {
            throw new IllegalArgumentException("install thumbprint is neither empty nor 43 base64url characters");
        }
        this.kdfSalt = requireLength(kdfSalt, SALT_BYTES, "kdf salt");
        this.kdf = Objects.requireNonNull(kdf, "kdf");
    }

    public Purpose purpose() {
        return purpose;
    }

    public int protocolVersion() {
        return protocolVersion;
    }

    public String scheme() {
        return scheme;
    }

    public String serverId() {
        return serverId;
    }

    public String username() {
        return username;
    }

    public byte[] challenge() {
        return challenge.clone();
    }

    public byte[] publicKey() {
        return publicKey.clone();
    }

    public String installThumbprint() {
        return installThumbprint;
    }

    public byte[] kdfSalt() {
        return kdfSalt.clone();
    }

    public KdfParams kdf() {
        return kdf;
    }

    /**
     * @return the bytes that are signed
     */
    public byte[] encode() {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream(256);
            DataOutputStream out = new DataOutputStream(bytes);
            field(out, purpose.label.getBytes(StandardCharsets.US_ASCII));
            field(out, integer(protocolVersion));
            field(out, scheme.getBytes(StandardCharsets.US_ASCII));
            field(out, serverId.getBytes(StandardCharsets.UTF_8));
            field(out, username.getBytes(StandardCharsets.UTF_8));
            field(out, challenge);
            field(out, publicKey);
            field(out, installThumbprint.getBytes(StandardCharsets.US_ASCII));
            field(out, kdfSalt);
            field(out, integer(kdf.version()));
            field(out, integer(kdf.iterations()));
            field(out, integer(kdf.memoryKib()));
            field(out, integer(kdf.parallelism()));
            out.flush();
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * The strict inverse of {@link #encode()}.
     *
     * @throws IllegalArgumentException for anything {@code encode} could not have produced: a wrong label, a missing,
     *                                  extra or oversized field, a field of the wrong size, text that is not valid
     *                                  UTF-8 or ASCII, or bytes left over at the end. It throws nothing else.
     */
    public static LoginTranscript decode(byte[] encoded) {
        if (encoded == null) {
            throw new IllegalArgumentException("no input");
        }
        try {
            ByteBuffer in = ByteBuffer.wrap(encoded);
            Purpose purpose = Purpose.fromLabel(ascii(next(in, 32)));
            int protocolVersion = integerOf(next(in, 4));
            String scheme = ascii(next(in, 16));
            String serverId = utf8(next(in, MAX_SERVER_ID_BYTES));
            String username = utf8(next(in, UsernameNormalizer.MAX_LENGTH * 4));
            byte[] challenge = next(in, CHALLENGE_BYTES);
            byte[] publicKey = next(in, PUBLIC_KEY_BYTES);
            String thumbprint = ascii(next(in, THUMBPRINT_CHARS));
            byte[] salt = next(in, SALT_BYTES);
            KdfParams kdf = new KdfParams(integerOf(next(in, 4)), integerOf(next(in, 4)), integerOf(next(in, 4)),
                    integerOf(next(in, 4)));
            if (in.hasRemaining()) {
                throw new IllegalArgumentException("bytes left over after the last field");
            }
            LoginTranscript transcript = new LoginTranscript(purpose, protocolVersion, scheme, serverId, username,
                    challenge, publicKey, thumbprint, salt, kdf);
            // The encoding is canonical: whatever was accepted must re-encode to exactly the same bytes.
            if (!Arrays.equals(transcript.encode(), encoded)) {
                throw new IllegalArgumentException("not the canonical encoding");
            }
            return transcript;
        } catch (RuntimeException e) {
            if (e instanceof IllegalArgumentException) {
                throw e;
            }
            // Any other failure on hostile input (a null, an index, an overflow) is reported the same way.
            throw new IllegalArgumentException("malformed transcript", e);
        }
    }

    // ------------------------------------------------------------------ encoding helpers

    private static void field(DataOutputStream out, byte[] value) throws IOException {
        out.writeInt(value.length);
        out.write(value);
    }

    private static byte[] integer(int value) {
        return ByteBuffer.allocate(4).putInt(value).array();
    }

    private static int integerOf(byte[] four) {
        if (four.length != 4) {
            throw new IllegalArgumentException("an integer field must be 4 bytes");
        }
        return ByteBuffer.wrap(four).getInt();
    }

    /** Reads one length-prefixed field, refusing a length that is negative, larger than the limit or than what is left. */
    private static byte[] next(ByteBuffer in, int maxLength) {
        if (in.remaining() < 4) {
            throw new IllegalArgumentException("truncated: no length");
        }
        int length = in.getInt();
        if (length < 0 || length > maxLength || length > in.remaining()) {
            throw new IllegalArgumentException("a field length is out of range");
        }
        byte[] value = new byte[length];
        in.get(value);
        return value;
    }

    private static String ascii(byte[] bytes) {
        for (byte b : bytes) {
            if (b < 0x20 || b > 0x7e) {
                throw new IllegalArgumentException("a text field holds a byte that is not printable ASCII");
            }
        }
        return new String(bytes, StandardCharsets.US_ASCII);
    }

    private static String utf8(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("a text field is not valid UTF-8");
        }
    }

    // ------------------------------------------------------------------ validation helpers

    private static byte[] requireLength(byte[] value, int length, String name) {
        Objects.requireNonNull(value, name);
        if (value.length != length) {
            throw new IllegalArgumentException(name + " must be " + length + " bytes");
        }
        return value.clone();
    }

    private static String requireAscii(String value, int min, int max, String name) {
        Objects.requireNonNull(value, name);
        if (value.length() < min || value.length() > max) {
            throw new IllegalArgumentException(name + " has the wrong length");
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c > 0x7e) {
                throw new IllegalArgumentException(name + " must be printable ASCII");
            }
        }
        return value;
    }

    private static String requireUtf8(String value, int minChars, int maxChars, int maxBytes, String name) {
        Objects.requireNonNull(value, name);
        if (value.length() < minChars || value.length() > maxChars
                || value.getBytes(StandardCharsets.UTF_8).length > maxBytes) {
            throw new IllegalArgumentException(name + " has the wrong length");
        }
        return value;
    }

    private static boolean isThumbprint(String value) {
        if (value.length() != THUMBPRINT_CHARS) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof LoginTranscript that && Arrays.equals(encode(), that.encode());
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(encode());
    }

    /** Never prints the challenge, the key or the salt. */
    @Override
    public String toString() {
        return "LoginTranscript[" + purpose + ", user=" + username + "]";
    }
}
