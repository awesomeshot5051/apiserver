package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.access.PolicyEngine;
import net.englandtechnologies.vaultapi.admin.SystemSettingsRepository;
import net.englandtechnologies.vaultapi.auth.AuthDtos.KeepaliveResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.LoginOutcome;
import net.englandtechnologies.vaultapi.auth.AuthDtos.OkResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.PreloginResponse;
import net.englandtechnologies.vaultapi.config.VaultProperties;
import net.englandtechnologies.vaultapi.sessionBinding.BindingPolicy;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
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
    private final SessionIssuer issuer;
    private final MfaLoginGate mfaGate;
    private final MfaPolicy mfaPolicy;
    private final SystemSettingsRepository settings;
    private final RateLimiters limiters;
    private final VaultProperties.Session sessionConfig;
    private final Clock clock;
    private final TransactionTemplate tx;
    private final net.englandtechnologies.vaultapi.config.LoginV2Settings loginSettings;
    private final BindingPolicy binding;

    public AuthService(UserRepository users, SessionRepository sessions, LoginAttemptRepository attempts,
                       ServerHasher hasher, ServerSecrets secrets, KdfProfileCache kdfProfiles,
                       PolicyEngine policies,
                       SessionIssuer issuer, MfaLoginGate mfaGate, MfaPolicy mfaPolicy,
                       SystemSettingsRepository settings, RateLimiters limiters, VaultProperties properties,
                       Clock clock, TransactionTemplate tx,
                       net.englandtechnologies.vaultapi.config.LoginV2Settings loginSettings, BindingPolicy binding) {
        this.users = users;
        this.sessions = sessions;
        this.attempts = attempts;
        this.hasher = hasher;
        this.secrets = secrets;
        this.kdfProfiles = kdfProfiles;
        this.policies = policies;
        this.issuer = issuer;
        this.mfaGate = mfaGate;
        this.mfaPolicy = mfaPolicy;
        this.settings = settings;
        this.limiters = limiters;
        this.sessionConfig = properties.session();
        this.clock = clock;
        this.tx = tx;
        this.loginSettings = loginSettings;
        this.binding = binding;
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

    public LoginOutcome login(String rawUsername, String authKeyText, String remoteAddress) {
        String ip = ClientAddress.forStorage(remoteAddress);
        Optional<String> normalized = UsernameNormalizer.normalize(rawUsername);
        LocalDateTime now = now();

        // 1. Rate limits first, before any hashing work.
        enforceLoginLimits(remoteAddress, normalized, ip, now);

        // 2. Input validation. These checks do not depend on whether the account exists.
        String username = normalized.orElseThrow(ApiException::badRequest);
        byte[] authKey = decodeFixed(authKeyText, AUTH_KEY_BYTES).orElseThrow(ApiException::badRequest);
        Arrays.fill(authKey, (byte) 0);

        // 3. Exactly one Argon2id verification, real or dummy.
        Optional<UserRow> found = users.findByUsername(username);
        // An account that signs in with a passkey does not sign in with the password: it is treated like a
        // disabled one, so the answer is the same as for a wrong password and nothing is revealed.
        boolean passwordless = found.isPresent() && found.get().passkeyLogin() && settings.passkeyLoginAllowed();
        // An account that has finished moving to v2 (or the whole server, with the v1 login switched off) does not sign in with an
        // auth key any more. Nothing is tested for it, so no failure is counted, and the answer is the uniform one.
        boolean v1Allowed = loginSettings.v1Login().enabled() && found.isPresent()
                && found.get().authScheme() != AuthScheme.V2 && found.get().authHash() != null;
        boolean eligible = found.isPresent() && found.get().isActive() && !found.get().isLocked(now) && !passwordless && v1Allowed;
        String hashToCheck = eligible ? found.get().authHash() : hasher.dummyHash();
        boolean matches = hasher.verify(authKeyText, hashToCheck);

        byte[] usernameHash = secrets.usernameHash(username);

        if (found.isEmpty()) {
            attempts.insert(usernameHash, null, ip, AttemptOutcome.UNKNOWN_USER, now);
            throw ApiException.invalidCredentials();
        }
        UserRow user = found.get();
        if (!user.isActive() || passwordless) {
            attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.DISABLED, now);
            throw ApiException.invalidCredentials();
        }
        if (user.isLocked(now)) {
            attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.LOCKED, now);
            throw ApiException.invalidCredentials();
        }
        if (!v1Allowed) {
            attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.SCHEME_MISMATCH, now);
            throw ApiException.invalidCredentials();
        }
        if (!matches) {
            recordBadCredentials(user, usernameHash, ip, now);
            log.info("Failed login for {} from {}", username, ip);
            throw ApiException.invalidCredentials();
        }

        // 4 and 5. The key is right: a second factor if the account has one, otherwise a session.
        String upgradedHash = hasher.needsRehash(user.authHash()) ? hasher.hash(authKeyText) : null;
        return completeLogin(user, ip, usernameHash, upgradedHash, now);
    }

    /**
     * Applies the login rate limits, per address and in total, the same for every login protocol. A refusal is
     * audited once per window (the first rejection) and ends the request.
     */
    void enforceLoginLimits(String remoteAddress, Optional<String> normalizedUsername, String ip, LocalDateTime now) {
        String key = RateLimiters.limiterKey(remoteAddress);
        SlidingWindowLimiter.Decision perIp = limiters.loginPerIp.tryAcquire(key);
        SlidingWindowLimiter.Decision global = perIp.allowed() ? limiters.loginGlobal.tryAcquire("global") : perIp;
        if (!perIp.allowed() || !global.allowed()) {
            SlidingWindowLimiter.Decision denied = perIp.allowed() ? global : perIp;
            if (denied.firstRejection()) {
                attempts.insert(secrets.usernameHash(normalizedUsername.orElse("")), null, ip, AttemptOutcome.RATE_LIMITED, now);
                log.warn("Login rate limit reached for {}", perIp.allowed() ? "all clients" : "client " + ip);
            }
            throw ApiException.rateLimited(denied.retryAfterSeconds());
        }
    }

    /**
     * Records one wrong credential for an existing, active, unlocked account. One transaction, so a wrong password costs
     * exactly one database commit, the same as the unknown, disabled and locked cases that only write the audit row.
     */
    void recordBadCredentials(UserRow user, byte[] usernameHash, String ip, LocalDateTime now) {
        tx.executeWithoutResult(status -> {
            users.recordFailure(user.id(), now);
            attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.BAD_CREDENTIALS, now);
        });
    }

    /**
     * The last step of a login that proved the password, whichever protocol proved it. With a second factor on the account
     * the person is not signed in yet: the failure counters stay as they are (so guessing the second factor is limited like
     * guessing the password) and a short-lived challenge is handed out instead of a session.
     *
     * @param upgradedHash a replacement v1 verifier hash to store, or null
     */
    LoginOutcome completeLogin(UserRow user, String ip, byte[] usernameHash, String upgradedHash, LocalDateTime now) {
        // Decide the binding first: with unbound sign-ins switched off, a sign-in without an install key ends here, before a
        // second-factor challenge or a session exists.
        String installId = binding.installIdForNewSession();
        Optional<AuthDtos.MfaRequiredResponse> challenge = mfaGate.challengeFor(user.id(), ip, installId, now);
        if (challenge.isPresent()) {
            if (upgradedHash != null) {
                users.replaceAuthHash(user.id(), upgradedHash);
            }
            log.info("Password accepted for {} from {}, second factor required", user.username(), ip);
            return challenge.get();
        }
        return issuer.issue(user, ip, usernameHash, upgradedHash, installId, now);
    }

    // ------------------------------------------------------------------ keepalive and logout

    /**
     * Extends the idle limit and returns a fresh allowedActions hint, so a changed template or
     * policy shows up without logging in again.
     */
    public KeepaliveResponse keepalive(String authorizationHeader, String remoteAddress) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));

        LocalDateTime now = now();
        Presented presented = presented(authorizationHeader);
        byte[] tokenHash = presented.hash();
        SessionRepository.ActiveSession session = sessions.findActive(tokenHash, now)
                .orElseThrow(ApiException::invalidSession);

        Optional<UserRow> user = users.findById(session.userId());
        if (user.isEmpty() || !user.get().isActive()) {
            // A disabled or deleted account loses its sessions immediately.
            sessions.revoke(tokenHash, now);
            throw ApiException.invalidSession();
        }
        binding.check(presented.scheme(), session.installId(), session.userId());

        LocalDateTime newIdle = min(now.plus(sessionConfig.idleTimeout()), session.absoluteExpiresAt());
        sessions.touch(tokenHash, now, newIdle);

        return new KeepaliveResponse(true, epochMillis(session.absoluteExpiresAt()), idleSeconds(),
                policies.allowedActions(session.userId()));
    }

    /**
     * A resolved session: who it belongs to and which token it is.
     */
    public record AuthenticatedSession(String userId, byte[] tokenHash, String impersonatorId, LocalDateTime absoluteExpiresAt,
                                       String installId) {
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
        AuthenticatedSession session = authenticateForSecuritySetup(authorizationHeader);
        // An account that must have a second factor and has none may only set one up. A switched session is
        // the SuperAdmin acting as someone else, so the rule is the SuperAdmin's, not the target's.
        if (!session.isImpersonated() && mfaPolicy.setupRequired(users.findById(session.userId()).orElseThrow(ApiException::invalidSession))) {
            throw ApiException.mfaSetupRequired();
        }
        return session;
    }

    /**
     * Like {@link #authenticateSession(String)} but without the second-factor rule. For the calls an account
     * needs in order to satisfy it: security settings, email, and changing the password.
     */
    public AuthenticatedSession authenticateForSecuritySetup(String authorizationHeader) {
        Presented presented = presented(authorizationHeader);
        byte[] tokenHash = presented.hash();
        SessionRepository.ActiveSession session = sessions.findActive(tokenHash, now())
                .orElseThrow(ApiException::invalidSession);
        Optional<UserRow> user = users.findById(session.userId());
        if (user.isEmpty() || !user.get().isActive()) {
            throw ApiException.invalidSession();
        }
        // The binding of the session to an install key, and the rules for sessions that have none (docs/LOGIN_V2_PLAN.md 6.4).
        binding.check(presented.scheme(), session.installId(), session.userId());
        return new AuthenticatedSession(session.userId(), tokenHash, session.impersonatorId(), session.absoluteExpiresAt(),
                session.installId());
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
        Presented presented = presented(authorizationHeader);
        byte[] tokenHash = presented.hash();
        SessionRepository.ActiveSession session = sessions.findActive(tokenHash, now).orElseThrow(ApiException::invalidSession);
        binding.check(presented.scheme(), session.installId(), session.userId());
        sessions.revoke(tokenHash, now);
        return new OkResponse(true);
    }

    // ------------------------------------------------------------------ helpers

    private static void throttle(SlidingWindowLimiter.Decision decision) {
        if (!decision.allowed()) {
            throw ApiException.rateLimited(decision.retryAfterSeconds());
        }
    }

    /** The token a request presented, and the scheme it used ("Bearer", or "DPoP" for a session bound to an install key). */
    private record Presented(String scheme, byte[] hash) {
    }

    private Presented presented(String authorizationHeader) {
        String scheme;
        int skip;
        if (authorizationHeader != null && authorizationHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            scheme = "Bearer";
            skip = 7;
        } else if (authorizationHeader != null && loginSettings.bindingActive()
                && authorizationHeader.regionMatches(true, 0, "DPoP ", 0, 5)) {
            scheme = "DPoP";
            skip = 5;
        } else {
            throw ApiException.invalidSession();
        }
        String token = authorizationHeader.substring(skip).trim();
        if (decodeFixed(token, TOKEN_BYTES).isEmpty()) {
            throw ApiException.invalidSession();
        }
        return new Presented(scheme, sha256(token));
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
