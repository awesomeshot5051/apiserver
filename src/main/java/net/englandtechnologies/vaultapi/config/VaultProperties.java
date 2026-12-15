package net.englandtechnologies.vaultapi.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.time.Duration;
import java.util.List;

/**
 * All application settings, bound from the {@code vault.*} keys of the configuration.
 *
 * <p>Secrets (database passwords, the server secret) are never given defaults. They come from
 * the external {@code server.yaml} or from environment variables, and are never committed.</p>
 *
 * @param database  connection used by the running web service
 * @param migrate   connection used only by the {@code migrate} command
 * @param security  server secret
 * @param kdf       Argon2id parameters handed to clients, which they use to derive the auth value
 * @param verifier  Argon2id parameters for the server-side hash of the auth value
 * @param session   session lifetimes
 * @param limits    rate limiting and lockout
 * @param proxy     which network peers may tell the server a client's real address
 * @param email     outgoing mail (verification codes), sent through the Resend HTTP API
 * @param webauthn  passkey settings (the web address passkeys are bound to)
 * @param sync      server-side vault sync (reserved, not available in this version)
 */
@ConfigurationProperties(prefix = "vault")
public record VaultProperties(
        @DefaultValue Database database,
        @DefaultValue Migrate migrate,
        @DefaultValue Security security,
        @DefaultValue Kdf kdf,
        @DefaultValue Verifier verifier,
        @DefaultValue Session session,
        @DefaultValue Limits limits,
        @DefaultValue Proxy proxy,
        @DefaultValue Email email,
        @DefaultValue WebAuthn webauthn,
        @DefaultValue Sync sync
) {

    /**
     * JDBC settings for the web service account (SELECT, INSERT, UPDATE, DELETE only).
     *
     * @param url            for example
     *                       {@code jdbc:mariadb://db.example:3306/etvaultguard?sslMode=verify-full&serverSslCert=/path/ca.pem}
     * @param username       the service account
     * @param password       its password
     * @param maxPoolSize    maximum pooled connections
     * @param connectTimeout maximum wait for a connection
     */
    public record Database(
            String url,
            String username,
            String password,
            @DefaultValue("10") int maxPoolSize,
            @DefaultValue("10s") Duration connectTimeout
    ) {
    }

    /**
     * The account that owns the schema. Used by the {@code migrate} command only.
     * The URL falls back to {@link Database#url()} when not set. The password is optional because
     * the account can log in with a client certificate given in the URL.
     */
    public record Migrate(String url, String username, String password) {
    }

    /**
     * @param serverSecret base64 text of at least 32 random bytes. Used to derive keys for
     *                     username hashes in the audit table and the fake salts returned for
     *                     unknown users. Changing it changes those fake salts, so keep it stable.
     */
    public record Security(String serverSecret) {
    }

    /**
     * Argon2id parameters that clients use. Stored per user, so changing these affects new
     * accounts and later password changes, not existing accounts.
     */
    public record Kdf(
            @DefaultValue("1") int version,
            @DefaultValue("3") int iterations,
            @DefaultValue("65536") int memoryKib,
            @DefaultValue("4") int parallelism
    ) {
    }

    /**
     * Parameters for the Argon2id hash the server stores of the client's auth value. The auth
     * value is already a high-entropy key, so these are moderate. They matter for the cost of
     * an unauthenticated login attempt, which is why they stay modest and rate limits apply first.
     */
    public record Verifier(
            @DefaultValue("2") int iterations,
            @DefaultValue("19456") int memoryKib,
            @DefaultValue("1") int parallelism
    ) {
    }

    /**
     * @param idleTimeout      a session ends after this long without a keepalive
     * @param absoluteLifetime a session ends this long after login no matter what
     */
    public record Session(
            @DefaultValue("15m") Duration idleTimeout,
            @DefaultValue("12h") Duration absoluteLifetime
    ) {
    }

    /**
     * @param loginPerIpPerMinute      login requests per client address per minute
     * @param loginGlobalPerMinute     login requests from all clients per minute
     * @param preloginPerIpPerMinute   prelogin requests per client address per minute
     * @param keepalivePerIpPerMinute  keepalive and logout requests per client address per minute
     * @param healthPerIpPerMinute     health checks per client address per minute
     * @param maxFailedAttempts        failures inside the window that lock an account
     * @param failureWindow            length of the failure counting window
     * @param lockoutMinutes           lockout length for the 1st, 2nd, 3rd ... lock; the last
     *                                 value repeats
     * @param attemptRetention         how long login_attempts rows are kept
     * @param registerPerIpPerHour     self-registrations allowed per client address per hour
     * @param registerGlobalPerHour    self-registrations allowed in total per hour
     * @param proofFailuresPerIpPerMinute refused DPoP proofs one address may cause per minute before its proofs are no longer
     *                                 examined (each costs an Ed25519 verification before any other limit can look at it)
     * @param passkeyCodeFailuresPerIpPerMinute wrong approval codes (and approval attempts on ceremonies that do not exist) one address
     *                                 may cause per minute before its further attempts are refused with 429
     */
    public record Limits(
            @DefaultValue("20") int loginPerIpPerMinute,
            @DefaultValue("300") int loginGlobalPerMinute,
            @DefaultValue("60") int preloginPerIpPerMinute,
            @DefaultValue("120") int keepalivePerIpPerMinute,
            @DefaultValue("60") int healthPerIpPerMinute,
            @DefaultValue("5") int maxFailedAttempts,
            @DefaultValue("15m") Duration failureWindow,
            @DefaultValue({"5", "15", "30", "60"}) List<Integer> lockoutMinutes,
            @DefaultValue("30d") Duration attemptRetention,
            @DefaultValue("5") int registerPerIpPerHour,
            @DefaultValue("30") int registerGlobalPerHour,
            @DefaultValue("30") int proofFailuresPerIpPerMinute,
            @DefaultValue("20") int passkeyCodeFailuresPerIpPerMinute
    ) {
    }

    /**
     * Real client address behind a tunnel or proxy (for example a Cloudflare tunnel).
     *
     * <p>By default nothing is trusted and the address is the TCP peer's. Only when the peer is
     * one of {@code trustedAddresses} is the {@code clientIpHeader} believed, so a client that
     * connects directly cannot forge its address.</p>
     *
     * @param trustedAddresses IP addresses or CIDR ranges of the tunnel or proxy, for example
     *                         {@code 127.0.0.1}, {@code ::1}, {@code 10.0.0.0/8}. Empty means none.
     * @param clientIpHeader   the header carrying the real address ({@code CF-Connecting-IP} for Cloudflare)
     */
    public record Proxy(
            @DefaultValue List<String> trustedAddresses,
            @DefaultValue("CF-Connecting-IP") String clientIpHeader
    ) {
    }

    /**
     * Outgoing mail through Resend (https://resend.com), which has a free tier. Mail is optional: with
     * {@code enabled} false (the default) nothing is sent and the features that need mail say so.
     *
     * <p>The API key is never put in this file. {@code apiKeyFile} names a file that holds only the key
     * (permissions 600, outside the repo), which is read when the first mail is sent.</p>
     *
     * @param enabled    send mail at all
     * @param from       the sender, for example {@code ETVaultGuard <noreply@example.com>}. The domain must be
     *                   verified in Resend.
     * @param apiKeyFile path of the file that holds the Resend API key
     * @param endpoint   Resend's send endpoint
     */
    public record Email(
            @DefaultValue("false") boolean enabled,
            @DefaultValue("ETVaultGuard <noreply@etvg.englandtechnologies.net>") String from,
            String apiKeyFile,
            @DefaultValue("https://api.resend.com/emails") String endpoint
    ) {
    }

    /**
     * Passkeys are bound to a web address. The browser refuses to use a passkey on any other address, so
     * these two values must match the public address of this API (the tunnel's host name).
     *
     * @param rpId   the host name, for example {@code vault.example.com} ({@code localhost} in development)
     * @param origin the full origin, for example {@code https://vault.example.com}
     * @param rpName the name the authenticator shows
     */
    public record WebAuthn(
            String rpId,
            String origin,
            @DefaultValue("ETVaultGuard") String rpName
    ) {
        public boolean configured() {
            return rpId != null && !rpId.isBlank() && origin != null && origin.startsWith("https://");
        }
    }

    /**
     * Server-side vault sync is a later, paid feature: ciphertext would go to object storage, with this API only
     * issuing short-lived upload and download links, never onto this host's disk. It is wired up (this setting and
     * the {@code sync} part of the key slot answers) but <b>not available in this version</b>. Setting {@code enabled}
     * to true changes nothing except a warning in the log, so nobody believes it is active.
     *
     * @param enabled reserved, keep false
     */
    public record Sync(
            @DefaultValue("false") boolean enabled
    ) {
    }
}
