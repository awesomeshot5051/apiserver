package net.englandtechnologies.vaultapi.sessionBinding;

import net.englandtechnologies.vaultapi.auth.ServerSecrets;
import org.springframework.stereotype.Component;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;

/**
 * The server nonce of RFC 9449 section 8: a value the client must put in its proofs, so a proof cannot be made long before it
 * is used. It keeps no state. A nonce is the issue time (8 bytes, seconds since 1970) followed by 16 bytes of an HMAC of that
 * time under a subkey of the server secret, base64url encoded (32 characters). It is accepted for five minutes and not before
 * it was issued (five seconds of clock difference allowed).
 *
 * <p>Every response carries a fresh nonce in {@code DPoP-Nonce}; an older one stays valid until it is five minutes old, so a
 * client that is a little behind is not refused for it. A request without a valid nonce is answered
 * {@code 401 use_dpop_nonce} with the new one.</p>
 */
@Component
public class NonceService {

    /** How long a nonce can be used after it was issued. */
    public static final Duration LIFETIME = Duration.ofMinutes(5);
    private static final long FUTURE_SKEW_SECONDS = 5;
    private static final int MAC_BYTES = 16;
    private static final int NONCE_BYTES = 8 + MAC_BYTES;

    private final ServerSecrets secrets;
    private final Clock clock;

    public NonceService(ServerSecrets secrets, Clock clock) {
        this.secrets = secrets;
        this.clock = clock;
    }

    /** A nonce for now. */
    public String issue() {
        return nonceAt(clock.instant());
    }

    /** The nonce the server would have issued at {@code time}. Public so tests can make an old or a future one. */
    public String nonceAt(Instant time) {
        byte[] stamp = ByteBuffer.allocate(8).putLong(time.getEpochSecond()).array();
        byte[] mac = Arrays.copyOf(secrets.dpopNonceMac(stamp), MAC_BYTES);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(ByteBuffer.allocate(NONCE_BYTES).put(stamp).put(mac).array());
    }

    /**
     * @return true if the text is a nonce this server issued, not more than five minutes ago and not in the future
     */
    public boolean isValid(String nonce) {
        if (nonce == null || nonce.length() != 32) {
            return false;
        }
        byte[] bytes;
        try {
            bytes = Base64.getUrlDecoder().decode(nonce);
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (bytes.length != NONCE_BYTES) {
            return false;
        }
        byte[] stamp = Arrays.copyOfRange(bytes, 0, 8);
        byte[] mac = Arrays.copyOfRange(bytes, 8, NONCE_BYTES);
        byte[] expected = Arrays.copyOf(secrets.dpopNonceMac(stamp), MAC_BYTES);
        if (!MessageDigest.isEqual(mac, expected)) {
            return false;
        }
        long issued = ByteBuffer.wrap(stamp).getLong();
        long now = clock.instant().getEpochSecond();
        return issued <= now + FUTURE_SKEW_SECONDS && now - issued <= LIFETIME.toSeconds();
    }
}
