package net.englandtechnologies.vaultapi.mfa;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * Time-based one-time passwords (RFC 6238) with the settings every authenticator app supports:
 * HMAC-SHA1, six digits, a 30 second step. Works with any app that scans a QR code or accepts a
 * secret (Google Authenticator, Microsoft Authenticator, Aegis, Authy, 1Password, Bitwarden ...),
 * so there is nothing to pay for and no vendor to depend on.
 *
 * <p>A code is accepted for the current step and one step either side (clock drift), and a step
 * that was already used is refused, so a code seen over a shoulder cannot be replayed.</p>
 */
public final class Totp {

    public static final int SECRET_BYTES = 20;
    static final int DIGITS = 6;
    static final int PERIOD_SECONDS = 30;
    private static final int WINDOW = 1;
    private static final String BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private Totp() {
    }

    public static byte[] newSecret(SecureRandom random) {
        byte[] secret = new byte[SECRET_BYTES];
        random.nextBytes(secret);
        return secret;
    }

    public static long stepAt(long epochSeconds) {
        return Math.floorDiv(epochSeconds, PERIOD_SECONDS);
    }

    /**
     * The code for one time step (RFC 4226 dynamic truncation).
     */
    public static String codeFor(byte[] secret, long step) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(secret, "HmacSHA1"));
            byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
            int offset = hash[hash.length - 1] & 0x0f;
            int binary = ((hash[offset] & 0x7f) << 24) | ((hash[offset + 1] & 0xff) << 16)
                    | ((hash[offset + 2] & 0xff) << 8) | (hash[offset + 3] & 0xff);
            int otp = binary % 1_000_000;
            return String.format("%0" + DIGITS + "d", otp);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA1 unavailable", e);
        }
    }

    /**
     * Checks a typed code.
     *
     * @param lastUsedStep the newest step already accepted for this account; that step and older ones are refused
     * @return the step the code belongs to, or -1 if the code is wrong, malformed or already used
     */
    public static long verify(byte[] secret, String typed, long epochSeconds, long lastUsedStep) {
        String code = typed == null ? "" : typed.replaceAll("[\\s-]", "");
        if (code.length() != DIGITS || !code.chars().allMatch(c -> c >= '0' && c <= '9')) {
            return -1;
        }
        byte[] given = code.getBytes(StandardCharsets.US_ASCII);
        long now = stepAt(epochSeconds);
        long matched = -1;
        // Every candidate is compared, whether or not an earlier one matched, so timing says nothing.
        for (long step = now - WINDOW; step <= now + WINDOW; step++) {
            byte[] expected = codeFor(secret, step).getBytes(StandardCharsets.US_ASCII);
            if (MessageDigest.isEqual(expected, given) && step > lastUsedStep) {
                matched = Math.max(matched, step);
            }
        }
        return matched;
    }

    public static String toBase32(byte[] data) {
        StringBuilder out = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bits = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                out.append(BASE32.charAt((buffer >> (bits - 5)) & 31));
                bits -= 5;
            }
        }
        if (bits > 0) {
            out.append(BASE32.charAt((buffer << (5 - bits)) & 31));
        }
        return out.toString();
    }

    /**
     * The address an authenticator app imports (shown as a QR code by clients that can).
     */
    public static String otpauthUri(String issuer, String account, byte[] secret) {
        return "otpauth://totp/" + enc(issuer) + ":" + enc(account) + "?secret=" + toBase32(secret)
                + "&issuer=" + enc(issuer) + "&algorithm=SHA1&digits=" + DIGITS + "&period=" + PERIOD_SECONDS;
    }

    private static String enc(String text) {
        return URLEncoder.encode(text, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
