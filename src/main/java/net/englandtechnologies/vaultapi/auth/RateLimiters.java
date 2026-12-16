package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * The set of request limiters, one per kind of request.
 *
 * <p>Limits apply to the client address taken from the socket. Because there is no reverse
 * proxy, {@code X-Forwarded-For} is never used. IPv6 clients are grouped by their /64 prefix,
 * because one customer normally controls a whole /64 and could otherwise rotate addresses
 * to dodge the limit.</p>
 */
@Component
public class RateLimiters {

    private static final long MINUTE = 60_000L;

    public final SlidingWindowLimiter loginPerIp;
    public final SlidingWindowLimiter loginGlobal;
    public final SlidingWindowLimiter preloginPerIp;
    /** Challenges of the v2 login, from all clients: every challenge is a database row, so the total is bounded. */
    public final SlidingWindowLimiter challengeGlobal;
    public final SlidingWindowLimiter keepalivePerIp;
    public final SlidingWindowLimiter healthPerIp;
    /** Public account parameters (KDF defaults). Fixed limit, not configurable. */
    public final SlidingWindowLimiter kdfDefaultsPerIp;
    /** Self-registration, per address and in total, per hour. Each call costs one Argon2 hash. */
    public final SlidingWindowLimiter registerPerIp;
    public final SlidingWindowLimiter registerGlobal;
    /** Account creation. Each call costs one Argon2 hash, so it is limited. */
    public final SlidingWindowLimiter createUserPerIp;
    /**
     * Refused DPoP proofs, per address. A proof is verified (an Ed25519 verification, a few hundred microseconds) before any other
     * limit can look at the request, so an address that keeps sending proofs that fail has them skipped for the rest of the window.
     */
    public final SlidingWindowLimiter proofFailuresPerIp;
    /** Wrong approval codes for a passkey sign-in, per address. */
    public final SlidingWindowLimiter passkeyCodeFailuresPerIp;

    public RateLimiters(VaultProperties properties) {
        VaultProperties.Limits l = properties.limits();
        this.loginPerIp = new SlidingWindowLimiter(l.loginPerIpPerMinute(), MINUTE);
        this.loginGlobal = new SlidingWindowLimiter(l.loginGlobalPerMinute(), MINUTE);
        this.preloginPerIp = new SlidingWindowLimiter(l.preloginPerIpPerMinute(), MINUTE);
        this.challengeGlobal = new SlidingWindowLimiter(l.loginGlobalPerMinute(), MINUTE);
        this.keepalivePerIp = new SlidingWindowLimiter(l.keepalivePerIpPerMinute(), MINUTE);
        this.healthPerIp = new SlidingWindowLimiter(l.healthPerIpPerMinute(), MINUTE);
        this.kdfDefaultsPerIp = new SlidingWindowLimiter(30, MINUTE);
        this.createUserPerIp = new SlidingWindowLimiter(30, MINUTE);
        this.registerPerIp = new SlidingWindowLimiter(l.registerPerIpPerHour(), 60 * MINUTE);
        this.registerGlobal = new SlidingWindowLimiter(l.registerGlobalPerHour(), 60 * MINUTE);
        this.proofFailuresPerIp = new SlidingWindowLimiter(l.proofFailuresPerIpPerMinute(), MINUTE);
        this.passkeyCodeFailuresPerIp = new SlidingWindowLimiter(l.passkeyCodeFailuresPerIpPerMinute(), MINUTE);
    }

    public void cleanup() {
        loginPerIp.cleanup();
        loginGlobal.cleanup();
        preloginPerIp.cleanup();
        challengeGlobal.cleanup();
        keepalivePerIp.cleanup();
        healthPerIp.cleanup();
        kdfDefaultsPerIp.cleanup();
        createUserPerIp.cleanup();
        registerPerIp.cleanup();
        registerGlobal.cleanup();
        proofFailuresPerIp.cleanup();
        passkeyCodeFailuresPerIp.cleanup();
    }

    /**
     * @param remoteAddress the socket address text, as returned by the servlet container
     * @return the key to rate limit on: the address for IPv4, the /64 prefix for IPv6
     */
    public static String limiterKey(String remoteAddress) {
        if (remoteAddress == null) {
            return "unknown";
        }
        if (remoteAddress.indexOf(':') < 0) {
            return remoteAddress;
        }
        try {
            // The container passes a literal address, so no DNS lookup happens here.
            byte[] bytes = InetAddress.getByName(remoteAddress).getAddress();
            if (bytes.length == 16) {
                StringBuilder sb = new StringBuilder("v6:");
                for (int i = 0; i < 8; i++) {
                    sb.append(String.format("%02x", bytes[i]));
                }
                return sb.toString();
            }
        } catch (UnknownHostException e) {
            // fall through
        }
        return remoteAddress;
    }
}
