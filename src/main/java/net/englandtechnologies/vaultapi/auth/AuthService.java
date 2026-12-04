package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.access.PolicyEngine;
import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.admin.SystemSettingsRepository;
import net.englandtechnologies.vaultapi.auth.AuthDtos.KeepaliveResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.LoginResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.OkResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.PreloginResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.UserInfo;
import net.englandtechnologies.vaultapi.config.VaultProperties;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;

/**
 * The login protocol (option b: the client sends a derived auth value, never the password).
 *
 * <p>Rules this class enforces:</p>
 * <ul>
 * <li>Unknown user, wrong auth value, disabled account and locked account all produce the same
 * {@code invalid_credentials} response.</li>
 * <li>Every login does exactly one Argon2id verification. For an unknown, disabled or locked
 * account it is run against a dummy hash, so the response time does not reveal which case it
 * was.</li>
 * <li>Every failed login ends in exactly one database commit (the failure counter and the audit
 * row share a transaction), because a commit is the slowest database step and would otherwise
 * separate a wrong password from an unknown account by several milliseconds.</li>
 * <li>Rate limits are checked before any hashing, so a flood cannot burn server CPU.</li>
 * <li>Tokens are random, stored only as SHA-256, and have an idle and an absolute limit.</li>
 * <li>The server never returns a stored hash. Prelogin returns only the public Argon2 inputs.</li>
 * </ul>
 */
@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private static final int TOKEN_BYTES = 32;
    private static final int AUTH_KEY_BYTES = 32;

    private final UserRepository users;
    private final SessionRepository sessions;
    private final LoginAttemptRepository attempts;
    private final ServerHasher hasher;
    private final ServerSecrets secrets;
    private final KdfProfileCache kdfProfiles;
    private final PolicyEngine policies;
    private final AccountRepository accounts;
    private final SystemSettingsRepository settings;
    private final RateLimiters limiters;
    private final VaultProperties.Session sessionConfig;
    private final Clock clock;
    private final SecureRandom random;
    private final TransactionTemplate tx;

    public AuthService(UserRepository users, SessionRepository sessions, LoginAttemptRepository attempts,
                       ServerHasher hasher, ServerSecrets secrets, KdfProfileCache kdfProfiles,
                       PolicyEngine policies, AccountRepository accounts, SystemSettingsRepository settings,
                       RateLimiters limiters, VaultProperties properties,
                       Clock clock, SecureRandom random, TransactionTemplate tx) {
        this.users = users;
        this.sessions = sessions;
        this.attempts = attempts;
        this.hasher = hasher;
        this.secrets = secrets;
        this.kdfProfiles = kdfProfiles;
        this.policies = policies;
        this.accounts = accounts;
        this.settings = settings;
        this.limiters = limiters;
        this.sessionConfig = properties.session();
        this.clock = clock;
        this.random = random;
        this.tx = tx;
    }

    // ------------------------------------------------------------------ prelogin

    /**
     * Returns the public Argon2 inputs for a username. A name that does not exist gets a
     * deterministic fake answer that looks the same, so this endpoint cannot be used to find
     * out which accounts exist.
     */
    public PreloginResponse prelogin(String rawUsername, String remoteAddress) {
        throttle(limiters.preloginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));

        String username = UsernameNormalizer.normalize(rawUsername).orElseThrow(ApiException::badRequest);

        Optional<UserRow> user = users.findByUsername(username);
        byte[] salt;
        KdfParams kdf;
        if (user.isPresent()) {
            salt = user.get().kdfSalt();
            kdf = user.get().kdf();
        } else {
            salt = secrets.fakeSalt(username);
            kdf = kdfProfiles.pick(secrets.fakeProfileIndex(username));
        }
        return new PreloginResponse("argon2id", encode(salt), kdf.iterations(), kdf.memoryKib(),
                kdf.parallelism(), kdf.version());
    }

    // ------------------------------------------------------------------ login

    public LoginResponse login(String rawUsername, String authKeyText, String remoteAddress) {
        String ip = ClientAddress.forStorage(remoteAddress);
        Optional<String> normalized = UsernameNormalizer.normalize(rawUsername);
        LocalDateTime now = now();

        // 1. Rate limits first, before any hashing work.
        String key = RateLimiters.limiterKey(remoteAddress);
        SlidingWindowLimiter.Decision perIp = limiters.loginPerIp.tryAcquire(key);
        SlidingWindowLimiter.Decision global = perIp.allowed() ? limiters.loginGlobal.tryAcquire("global") : perIp;
        if (!perIp.allowed() || !global.allowed()) {
            SlidingWindowLimiter.Decision denied = perIp.allowed() ? global : perIp;
            if (denied.firstRejection()) {
                attempts.insert(secrets.usernameHash(normalized.orElse("")), null, ip, AttemptOutcome.RATE_LIMITED, now);
                log.warn("Login rate limit reached for {}", perIp.allowed() ? "all clients" : "client " + ip);
            }
            throw ApiException.rateLimited(denied.retryAfterSeconds());
        }

        // 2. Input validation. These checks do not depend on whether the account exists.
        String username = normalized.orElseThrow(ApiException::badRequest);
        byte[] authKey = decodeFixed(authKeyText, AUTH_KEY_BYTES).orElseThrow(ApiException::badRequest);
        Arrays.fill(authKey, (byte) 0);

        // 3. Exactly one Argon2id verification, real or dummy.
        Optional<UserRow> found = users.findByUsername(username);
        boolean eligible = found.isPresent() && found.get().isActive() && !found.get().isLocked(now);
        String hashToCheck = eligible ? found.get().authHash() : hasher.dummyHash();
        boolean matches = hasher.verify(authKeyText, hashToCheck);

        byte[] usernameHash = secrets.usernameHash(username);

        if (found.isEmpty()) {
            attempts.insert(usernameHash, null, ip, AttemptOutcome.UNKNOWN_USER, now);
            throw ApiException.invalidCredentials();
        }
        UserRow user = found.get();
        if (!user.isActive()) {
            attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.DISABLED, now);
            throw ApiException.invalidCredentials();
        }
        if (user.isLocked(now)) {
            attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.LOCKED, now);
            throw ApiException.invalidCredentials();
        }
        if (!matches) {
            // One transaction, so a wrong password costs exactly one database commit, the same as
            // the unknown, disabled and locked cases that only write the audit row.
            tx.executeWithoutResult(status -> {
                users.recordFailure(user.id(), now);
                attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.BAD_CREDENTIALS, now);
            });
            log.info("Failed login for {} from {}", username, ip);
            throw ApiException.invalidCredentials();
        }

        // 4. Success.
        String upgradedHash = hasher.needsRehash(user.authHash()) ? hasher.hash(authKeyText) : null;
        users.recordSuccess(user.id(), now, upgradedHash);

        String token = newToken();
        LocalDateTime idleExpires = now.plus(sessionConfig.idleTimeout());
        LocalDateTime absoluteExpires = now.plus(sessionConfig.absoluteLifetime());
        sessions.insert(sha256(token), user.id(), now, min(idleExpires, absoluteExpires), absoluteExpires, ip);
        attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.SUCCESS, now);
        log.info("Login succeeded for {} from {}", username, ip);

        return new LoginResponse(true, token, epochMillis(absoluteExpires), idleSeconds(),
                new UserInfo(user.id(), user.username(), user.displayName(),
                        user.mustChangePassword() || settings.passwordExpired(user.id(), now),
                        accounts.roleOf(user.id()).name()),
                policies.allowedActions(user.id()));
    }

    // ------------------------------------------------------------------ keepalive and logout

    /**
     * Extends the idle limit and returns a fresh allowedActions hint, so a changed template or
     * policy shows up without logging in again.
     */
    public KeepaliveResponse keepalive(String authorizationHeader, String remoteAddress) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));

        LocalDateTime now = now();
        byte[] tokenHash = tokenHashFrom(authorizationHeader);
        SessionRepository.ActiveSession session = sessions.findActive(tokenHash, now)
                .orElseThrow(ApiException::invalidSession);

        Optional<UserRow> user = users.findById(session.userId());
        if (user.isEmpty() || !user.get().isActive()) {
            // A disabled or deleted account loses its sessions immediately.
            sessions.revoke(tokenHash, now);
            throw ApiException.invalidSession();
        }

        LocalDateTime newIdle = min(now.plus(sessionConfig.idleTimeout()), session.absoluteExpiresAt());
        sessions.touch(tokenHash, now, newIdle);

        return new KeepaliveResponse(true, epochMillis(session.absoluteExpiresAt()), idleSeconds(),
                policies.allowedActions(session.userId()));
    }

    /**
     * A resolved session: who it belongs to and which token it is.
     */
    public record AuthenticatedSession(String userId, byte[] tokenHash, String impersonatorId, LocalDateTime absoluteExpiresAt) {
        public boolean isImpersonated() {
            return impersonatorId != null;
        }
    }

    /**
     * Resolves a bearer token to the signed-in, active user. For endpoints other than the auth
     * ones. Does not extend the session; only keepalive does that.
     *
     * @throws ApiException invalid_session if the token is missing, wrong, expired or revoked, or
     *                      its account is disabled or gone
     */
    public AuthenticatedSession authenticateSession(String authorizationHeader) {
        byte[] tokenHash = tokenHashFrom(authorizationHeader);
        SessionRepository.ActiveSession session = sessions.findActive(tokenHash, now())
                .orElseThrow(ApiException::invalidSession);
        Optional<UserRow> user = users.findById(session.userId());
        if (user.isEmpty() || !user.get().isActive()) {
            throw ApiException.invalidSession();
        }
        return new AuthenticatedSession(session.userId(), tokenHash, session.impersonatorId(), session.absoluteExpiresAt());
    }

    /**
     * Like {@link #authenticateSession(String)} but returns only the user id.
     */
    public String authenticate(String authorizationHeader) {
        return authenticateSession(authorizationHeader).userId();
    }

    public OkResponse logout(String authorizationHeader, String remoteAddress) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));

        LocalDateTime now = now();
        byte[] tokenHash = tokenHashFrom(authorizationHeader);
        sessions.findActive(tokenHash, now).orElseThrow(ApiException::invalidSession);
        sessions.revoke(tokenHash, now);
        return new OkResponse(true);
    }

    // ------------------------------------------------------------------ helpers

    private static void throttle(SlidingWindowLimiter.Decision decision) {
        if (!decision.allowed()) {
            throw ApiException.rateLimited(decision.retryAfterSeconds());
        }
    }

    private byte[] tokenHashFrom(String authorizationHeader) {
        if (authorizationHeader == null || !authorizationHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            throw ApiException.invalidSession();
        }
        String token = authorizationHeader.substring(7).trim();
        if (decodeFixed(token, TOKEN_BYTES).isEmpty()) {
            throw ApiException.invalidSession();
        }
        return sha256(token);
    }

    private String newToken() {
        byte[] bytes = new byte[TOKEN_BYTES];
        random.nextBytes(bytes);
        return encode(bytes);
    }

    private static Optional<byte[]> decodeFixed(String text, int expectedBytes) {
        if (text == null || text.length() > 64) {
            return Optional.empty();
        }
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(text);
            if (decoded.length != expectedBytes) {
                return Optional.empty();
            }
            return Optional.of(decoded);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static byte[] sha256(String text) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private LocalDateTime now() {
        return LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
    }

    private static LocalDateTime min(LocalDateTime a, LocalDateTime b) {
        return a.isBefore(b) ? a : b;
    }

    private static long epochMillis(LocalDateTime utc) {
        return utc.toInstant(ZoneOffset.UTC).toEpochMilli();
    }

    private int idleSeconds() {
        Duration idle = sessionConfig.idleTimeout();
        return (int) idle.toSeconds();
    }
}
