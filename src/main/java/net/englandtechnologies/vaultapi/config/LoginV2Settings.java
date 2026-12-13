package net.englandtechnologies.vaultapi.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * Settings of the v2 login (docs/LOGIN_V2_PLAN.md). They live under {@code vault.security}, next to the server secret.
 *
 * <p>The v2 endpoints answer {@code 404 not_found}, as a server that has never heard of them would, until a server id is
 * configured. That is deliberate: the id is part of every signed login, so a server without one cannot take part, and a
 * client that gets a 404 knows the server is too old for v2.</p>
 *
 * @param serverId the name of this server inside every signed login (a client compares it with the host name of the
 *                 address it was configured with, and refuses to sign in on a mismatch). Never derived from a request
 *                 header. Usually the public host name, for example {@code api.englandtechnologies.net}.
 * @param loginV2  switches and timing of the v2 login
 * @param v1Login  the switch that turns the v1 login (the replayable authKey) off for everyone
 */
@ConfigurationProperties(prefix = "vault.security")
public record LoginV2Settings(
        String serverId,
        @DefaultValue LoginV2 loginV2,
        @DefaultValue V1Login v1Login
) {

    /** The longest server id the signed transcript can carry. */
    public static final int MAX_SERVER_ID_BYTES = 255;

    public LoginV2Settings {
        if (serverId != null) {
            serverId = serverId.trim();
            if (serverId.isEmpty()) {
                serverId = null;
            } else if (serverId.getBytes(StandardCharsets.UTF_8).length > MAX_SERVER_ID_BYTES
                    || serverId.chars().anyMatch(c -> c < 0x20 || c == 0x7f)) {
                throw new IllegalArgumentException("vault.security.server-id must be at most " + MAX_SERVER_ID_BYTES
                        + " bytes and hold no control characters");
            }
        }
    }

    /**
     * @param enabled           false switches the v2 login off whatever the server id is
     * @param challengeLifetime how long a challenge can be used (5 seconds to 5 minutes)
     * @param v1HashRetention   how long after an account's first successful v2 login its v1 hash is kept, so the upgrade can
     *                          be rolled back (default 14 days). The cleanup task clears the hash after that.
     */
    public record LoginV2(
            @DefaultValue("true") boolean enabled,
            @DefaultValue("60s") Duration challengeLifetime,
            @DefaultValue("14d") Duration v1HashRetention
    ) {
        public LoginV2 {
            if (challengeLifetime.compareTo(Duration.ofSeconds(5)) < 0 || challengeLifetime.compareTo(Duration.ofMinutes(5)) > 0) {
                throw new IllegalArgumentException("vault.security.login-v2.challenge-lifetime must be between 5s and 5m");
            }
            if (v1HashRetention.isNegative()) {
                throw new IllegalArgumentException("vault.security.login-v2.v1-hash-retention must not be negative");
            }
        }
    }

    /**
     * @param enabled false refuses the v1 login (and every v1 style proof of the password) for every account. The accounts
     *                that were still on v1 are then locked out until an administrator resets them, which is why it is a
     *                switch and not a date. Default true.
     */
    public record V1Login(@DefaultValue("true") boolean enabled) {
    }

    /**
     * @return true if the v2 endpoints are served
     */
    public boolean active() {
        return loginV2.enabled() && serverId != null;
    }
}
