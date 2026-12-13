package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.admin.SystemSettingsRepository;
import net.englandtechnologies.vaultapi.auth.AuthDtos.LoginOutcome;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.BeginRequest;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.BeginResponse;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.LoginRequest;
import net.englandtechnologies.vaultapi.config.LoginV2Settings;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

/**
 * The v2 login (docs/LOGIN_V2_PLAN.md): a signature over a challenge the server chose, instead of a key that is the same at
 * every login.
 *
 * <ol>
 * <li>{@link #begin}: the client names itself and gets a fresh single-use challenge together with its salt and cost.</li>
 * <li>{@link #login}: the client returns the challenge and an Ed25519 signature over the {@link LoginTranscript}. The server
 * rebuilds that transcript from what it knows (never from what the client claims), uses the challenge up, and checks the
 * signature against the account's stored public key.</li>
 * </ol>
 *
 * <p>What v1 guaranteed still holds. Unknown, wrong, disabled, pending, locked and passkey-only accounts all produce the same
 * {@code 401 invalid_credentials}. Every attempt does exactly one challenge update and one signature verification (against a
 * dummy key when the account is not eligible), and every failure ends in one more commit, so time and work do not say which
 * case it was. Rate limits are checked first, a wrong signature counts toward the same lockout, a locked account rejects even a
 * correct signature, and a correct signature on an account with a second factor leaves the counters alone and hands out the
 * second-factor challenge. Nothing here logs a signature, a challenge or a key.</p>
 *
 * <p>Two outcomes are deliberately not counted as a wrong password: a challenge that is unknown, used, expired or meant for
 * someone else (otherwise anyone who replays an old message could lock its owner out), and a login for an account that has
 * no v2 key yet (it cannot be guessed at through v2, and a client that tries v2 first would otherwise punish every v1 account).</p>
 */
@Service
public class LoginV2Service {

    private static final Logger log = LoggerFactory.getLogger(LoginV2Service.class);

    private static final String SCHEME = LoginTranscript.SCHEME_SIG;
    private static final int MAX_SCHEMES = 8;
    private static final int MAX_SCHEME_CHARS = 32;
    private static final int SIGNATURE_BYTES = Ed25519Verifier.SIGNATURE_BYTES;

    private final LoginV2Settings settings;
    private final UserRepository users;
    private final LoginAttemptRepository attempts;
    private final ServerSecrets secrets;
    private final KdfProfileCache kdfProfiles;
    private final LoginChallengeService challenges;
    private final AuthService auth;
    private final SystemSettingsRepository systemSettings;
    private final RateLimiters limiters;
    private final Clock clock;
    /** A valid public key nobody holds the private half of, checked against when the account is not eligible. */
    private final byte[] dummyPublicKey;

    public LoginV2Service(LoginV2Settings settings, UserRepository users, LoginAttemptRepository attempts,
                          ServerSecrets secrets, KdfProfileCache kdfProfiles, LoginChallengeService challenges,
                          AuthService auth, SystemSettingsRepository systemSettings, RateLimiters limiters, Clock clock,
                          SecureRandom random) {
        this.settings = settings;
        this.users = users;
        this.attempts = attempts;
        this.secrets = secrets;
        this.kdfProfiles = kdfProfiles;
        this.challenges = challenges;
        this.auth = auth;
        this.systemSettings = systemSettings;
        this.limiters = limiters;
        this.clock = clock;
        byte[] seed = new byte[32];
        random.nextBytes(seed);
        this.dummyPublicKey = new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded();
        if (!settings.active()) {
            log.warn("The v2 login is off: vault.security.server-id is not set (or vault.security.login-v2.enabled is false). "
                    + "The /v2 endpoints answer 404 until it is configured.");
        }
    }

    // ------------------------------------------------------------------ begin

    /**
     * Hands out a challenge and the public inputs for deriving the key. A name that does not exist gets a deterministic fake
     * salt and cost and a stored challenge, so the answer has the same shape and the same work as a real one.
     */
    public BeginResponse begin(BeginRequest request, String remoteAddress) {
        requireActive();
        String key = RateLimiters.limiterKey(remoteAddress);
        throttle(limiters.preloginPerIp.tryAcquire(key));
        throttle(limiters.challengeGlobal.tryAcquire("global"));

        String username = UsernameNormalizer.normalize(request == null ? null : request.username()).orElseThrow(ApiException::badRequest);
        requireSigScheme(request.schemes());

        Optional<UserRow> found = users.findByUsername(username);
        byte[] salt;
        KdfParams kdf;
        if (found.isPresent()) {
            salt = found.get().kdfSalt();
            kdf = found.get().kdf();
        } else {
            salt = secrets.fakeSalt(username);
            kdf = kdfProfiles.pick(secrets.fakeProfileIndex(username));
        }
        byte[] challenge = challenges.issue(ExchangePurpose.LOGIN, username, found.map(UserRow::id).orElse(null), now());
        return new BeginResponse(true, SCHEME, LoginTranscript.PROTOCOL_VERSION, settings.serverId(), username,
                encode(challenge), (int) settings.loginV2().challengeLifetime().toSeconds(), "argon2id", encode(salt),
                kdf.iterations(), kdf.memoryKib(), kdf.parallelism(), kdf.version());
    }

    /**
     * Hands out a challenge to a signed-in account, for proving the password again ({@link ExchangePurpose#REAUTH}) or for
     * registering a v2 key ({@link ExchangePurpose#UPGRADE}). The answer has the shape of {@link #begin}, with the salt and
     * cost of the account itself.
     */
    public BeginResponse beginForSession(String authorization, ExchangePurpose purpose, String remoteAddress) {
        requireActive();
        throttle(limiters.preloginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        throttle(limiters.challengeGlobal.tryAcquire("global"));
        AuthService.AuthenticatedSession session = auth.authenticateForSecuritySetup(authorization);
        if (session.isImpersonated()) {
            throw ApiException.forbidden(); // a switched session never changes or proves the real user's credentials
        }
        UserRow user = users.findById(session.userId()).orElseThrow(ApiException::invalidSession);
        byte[] challenge = challenges.issue(purpose, user.username(), user.id(), now());
        return new BeginResponse(true, SCHEME, LoginTranscript.PROTOCOL_VERSION, settings.serverId(), user.username(),
                encode(challenge), (int) settings.loginV2().challengeLifetime().toSeconds(), "argon2id", encode(user.kdfSalt()),
                user.kdf().iterations(), user.kdf().memoryKib(), user.kdf().parallelism(), user.kdf().version());
    }

    // ------------------------------------------------------------------ login

    public LoginOutcome login(LoginRequest request, String remoteAddress) {
        requireActive();
        String ip = ClientAddress.forStorage(remoteAddress);
        Optional<String> normalized = UsernameNormalizer.normalize(request == null ? null : request.username());
        LocalDateTime now = now();

        // 1. Rate limits first, the same ones as the v1 login.
        auth.enforceLoginLimits(remoteAddress, normalized, ip, now);

        // 2. Input validation. None of it depends on whether the account exists.
        String username = normalized.orElseThrow(ApiException::badRequest);
        byte[] challenge = decodeFixed(request.challenge(), LoginTranscript.CHALLENGE_BYTES).orElseThrow(ApiException::badRequest);
        byte[] signature = decodeFixed(request.signature(), SIGNATURE_BYTES).orElseThrow(ApiException::badRequest);
        String thumbprint = request.installThumbprint() == null ? "" : request.installThumbprint();
        if (!thumbprint.isEmpty() && !isThumbprint(thumbprint)) {
            throw ApiException.badRequest();
        }
        byte[] usernameHash = secrets.usernameHash(username);

        // 3. Use the challenge up before anything else is decided, so a failed attempt burns it and a second try with the
        // same message finds nothing. One statement: of two simultaneous requests only one can win.
        boolean challengeOk = challenges.consume(ExchangePurpose.LOGIN, challenge, username, now);

        // 4. The account and exactly one signature verification, real or dummy.
        Optional<UserRow> found = users.findByUsername(username);
        // An account that signs in with a passkey does not sign in with a password: treated like a disabled one.
        boolean passwordless = found.isPresent() && found.get().passkeyLogin() && systemSettings.passkeyLoginAllowed();
        boolean hasKey = found.isPresent() && found.get().authScheme() != AuthScheme.V1 && found.get().sigPublicKey() != null;
        boolean eligible = challengeOk && found.isPresent() && found.get().isActive() && !found.get().isLocked(now)
                && !passwordless && hasKey;

        byte[] salt = found.isPresent() ? found.get().kdfSalt() : secrets.fakeSalt(username);
        KdfParams kdf = found.isPresent() ? found.get().kdf() : kdfProfiles.pick(secrets.fakeProfileIndex(username));
        byte[] publicKey = eligible ? found.get().sigPublicKey() : dummyPublicKey;
        byte[] transcript = new LoginTranscript(LoginTranscript.Purpose.LOGIN, LoginTranscript.PROTOCOL_VERSION, SCHEME,
                settings.serverId(), username, challenge, publicKey, thumbprint, salt, kdf).encode();
        boolean signatureOk = Ed25519Verifier.verify(publicKey, transcript, signature);

        // 5. The outcome. Every failure is the same answer; only the audit row differs.
        if (!challengeOk) {
            attempts.insert(usernameHash, found.map(UserRow::id).orElse(null), ip, AttemptOutcome.BAD_CHALLENGE, now);
            throw ApiException.invalidCredentials();
        }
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
        if (!hasKey) {
            attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.SCHEME_MISMATCH, now);
            throw ApiException.invalidCredentials();
        }
        if (!signatureOk) {
            auth.recordBadCredentials(user, usernameHash, ip, now);
            log.info("Failed v2 login for {} from {}", username, ip);
            throw ApiException.invalidCredentials();
        }

        // 6. The signature is right. The first one on an account that was only upgraded proves that v2 works end to end for it:
        // from now on v1 is refused for the account, and its v1 hash is cleared once the retention period is over.
        if (user.authScheme() == AuthScheme.V2_PENDING && users.markV2Active(user.id(), now)) {
            log.info("{} signed in with v2 for the first time, v1 is now refused for the account", username);
        }
        // A second factor if the account has one, otherwise a session.
        return auth.completeLogin(user, ip, usernameHash, null, now);
    }

    // ------------------------------------------------------------------ helpers

    private void requireActive() {
        if (!settings.active()) {
            throw ApiException.notFound();
        }
    }

    private static void requireSigScheme(List<String> schemes) {
        if (schemes == null || schemes.isEmpty() || schemes.size() > MAX_SCHEMES) {
            throw ApiException.badRequest();
        }
        boolean offered = false;
        for (String scheme : schemes) {
            if (scheme == null || scheme.length() > MAX_SCHEME_CHARS) {
                throw ApiException.badRequest();
            }
            offered |= SCHEME.equals(scheme);
        }
        if (!offered) {
            throw ApiException.badRequest();
        }
    }

    private static void throttle(SlidingWindowLimiter.Decision decision) {
        if (!decision.allowed()) {
            throw ApiException.rateLimited(decision.retryAfterSeconds());
        }
    }

    private static Optional<byte[]> decodeFixed(String text, int expectedBytes) {
        if (text == null || text.length() > 128) {
            return Optional.empty();
        }
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(text);
            return decoded.length == expectedBytes ? Optional.of(decoded) : Optional.empty();
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static boolean isThumbprint(String value) {
        if (value.length() != LoginTranscript.THUMBPRINT_CHARS) {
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

    private static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private LocalDateTime now() {
        return LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
    }
}
