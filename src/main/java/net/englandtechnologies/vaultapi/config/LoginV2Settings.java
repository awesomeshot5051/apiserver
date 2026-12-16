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
 * @param publicOrigin the address clients use to reach this server, for example {@code https://api.englandtechnologies.net}
 *                 (scheme, host and an optional port, nothing else). Every DPoP proof names the address it was made for, and the
 *                 server compares that with this value and never with a request header, because the tunnel in front of it can
 *                 rewrite the headers. Without it session binding is off and the v2 endpoints answer 404, like a server without a
 *                 server id: a login that cannot be bound is not offered. {@code http} is accepted only for a loopback host.
 * @param sessionBinding which unbound sessions are tolerated (see {@link SessionBinding})
 * @param serverId the name of this server inside every signed login (a client compares it with the host name of the
 *                 address it was configured with, and refuses to sign in on a mismatch). Never derived from a request
 *                 header. Usually the public host name, for example {@code api.englandtechnologies.net}.
 * @param loginV2  switches and timing of the v2 login
 * @param v1Login  the switch that turns the v1 login (the replayable authKey) off for everyone
 */
@ConfigurationProperties(prefix = "vault.security")
public record LoginV2Settings(
        String serverId,
        String publicOrigin,
        @DefaultValue LoginV2 loginV2,
        @DefaultValue V1Login v1Login,
        @DefaultValue SessionBinding sessionBinding
) {

    /** The longest server id the signed transcript can carry. */
    public static final int MAX_SERVER_ID_BYTES = 255;

    public LoginV2Settings {
        publicOrigin = normalizeOrigin(publicOrigin);
        if (sessionBinding != null && !sessionBinding.allowUnbound() && publicOrigin == null) {
            throw new IllegalArgumentException("vault.security.session-binding.allow-unbound=false needs vault.security.public-origin: "
                    + "without it no session can be bound and nobody could sign in");
        }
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
     * @param allowUnbound          true (the default, while old clients exist) lets a person sign in without presenting an install key.
     *                              false refuses that sign in with {@code 403 binding_required}, so every session is bound.
     * @param allowUnboundSensitive true lets an unbound session do the sensitive things (change the password or email, change the
     *                              second factor, replace the vault key slots, switch user, upgrade to v2) and act as an
     *                              administrator. false answers those with {@code 403 binding_required}. Default true for now,
     *                              so old clients keep working; the production rollout sets it to false (docs/DEPLOY.md).
     */
    public record SessionBinding(
            @DefaultValue("true") boolean allowUnbound,
            @DefaultValue("true") boolean allowUnboundSensitive
    ) {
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
     * @return true if the v2 endpoints are served: switched on, with a server id and a public origin
     */
    public boolean active() {
        return loginV2.enabled() && serverId != null && publicOrigin != null;
    }

    /**
     * @return true if DPoP proofs are checked and sessions can be bound (a public origin is configured)
     */
    public boolean bindingActive() {
        return publicOrigin != null;
    }

    /**
     * Reduces an address to {@code scheme://host[:port]} in lower case with the default port left out, or fails.
     *
     * @return the normalized origin, or null for a blank value
     * @throws IllegalArgumentException if it is anything but a plain origin
     */
    static String normalizeOrigin(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String text = raw.trim();
        java.net.URI uri;
        try {
            uri = new java.net.URI(text);
        } catch (java.net.URISyntaxException e) {
            throw new IllegalArgumentException("vault.security.public-origin is not an address");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(java.util.Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(java.util.Locale.ROOT);
        boolean plainPath = uri.getRawPath() == null || uri.getRawPath().isEmpty();
        if (!(scheme.equals("https") || scheme.equals("http")) || host.isEmpty() || uri.getRawUserInfo() != null
                || !plainPath || uri.getRawQuery() != null || uri.getRawFragment() != null || text.endsWith("/")) {
            throw new IllegalArgumentException("vault.security.public-origin must look like https://host or https://host:port, "
                    + "with no path, query or user name");
        }
        boolean loopback = host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]");
        if (scheme.equals("http") && !loopback) {
            throw new IllegalArgumentException("vault.security.public-origin must use https (http is accepted only for localhost)");
        }
        int port = uri.getPort();
        boolean defaultPort = port == -1 || (scheme.equals("https") && port == 443) || (scheme.equals("http") && port == 80);
        return scheme + "://" + host + (defaultPort ? "" : ":" + port);
    }
}
