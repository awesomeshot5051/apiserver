package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.UpgradeRequest;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.UpgradeResponse;
import net.englandtechnologies.vaultapi.config.LoginV2Settings;
import net.englandtechnologies.vaultapi.mfa.MfaService;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Optional;

/**
 * Moves an account from the v1 login to the v2 login (docs/LOGIN_V2_PLAN.md, step I5). The client has the password at a login
 * it just completed with v1, derives the v2 key from the same Argon2id output, and registers its public key here.
 *
 * <p>What the request must carry, and the order it is checked in:</p>
 * <ol>
 * <li>A signed-in session of the real user (not a switched one, and not one that must still set up a second factor).</li>
 * <li>The v1 proof: {@code currentAuthKey}. A wrong one counts as a failed login, like everywhere else.</li>
 * <li>A single-use challenge from {@code POST /v2/auth/upgrade/begin}, used up before anything else is decided.</li>
 * <li>The new key's signature over the {@code etvg-register-v2} transcript, which proves the key is held (a bad one is a 400).</li>
 * <li>A fresh code, when the account has an authenticator app (a wrong one counts as a failed second factor).</li>
 * </ol>
 *
 * <p>The state change is one guarded statement inside one transaction together with using the second-factor code up: if either
 * does not happen, neither does. A failure at any step leaves the account's scheme, key and hash exactly as they were. The
 * failure counters follow the usual rules (a wrong password or code counts, a replayed challenge does not). The account becomes
 * {@code V2_PENDING}: v1 keeps working until its first successful v2 login, which proves v2 works for it end to end.</p>
 */
@Service
public class UpgradeService {

    private static final Logger log = LoggerFactory.getLogger(UpgradeService.class);

    /** Thrown inside the transaction to roll it back; never leaves this class. */
    private static final class Rollback extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final boolean secondFactor;

        Rollback(boolean secondFactor) {
            super(null, null, false, false);
            this.secondFactor = secondFactor;
        }
    }

    private final AuthService auth;
    private final UserRepository users;
    private final ServerHasher hasher;
    private final ServerSecrets secrets;
    private final LoginAttemptRepository attempts;
    private final LoginChallengeService challenges;
    private final MfaService mfa;
    private final RateLimiters limiters;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final LoginV2Settings settings;

    public UpgradeService(AuthService auth, UserRepository users, ServerHasher hasher, ServerSecrets secrets,
                          LoginAttemptRepository attempts, LoginChallengeService challenges, MfaService mfa,
                          RateLimiters limiters, TransactionTemplate tx, Clock clock, LoginV2Settings settings) {
        this.auth = auth;
        this.users = users;
        this.hasher = hasher;
        this.secrets = secrets;
        this.attempts = attempts;
        this.challenges = challenges;
        this.mfa = mfa;
        this.limiters = limiters;
        this.tx = tx;
        this.clock = clock;
        this.settings = settings;
    }

    public UpgradeResponse upgrade(String authorization, UpgradeRequest body, String remoteAddress) {
        if (!settings.active()) {
            throw ApiException.notFound();
        }
        SlidingWindowLimiter.Decision decision = limiters.loginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress));
        if (!decision.allowed()) {
            throw ApiException.rateLimited(decision.retryAfterSeconds());
        }
        AuthService.AuthenticatedSession session = auth.authenticateSession(authorization);
        if (session.isImpersonated()) {
            throw ApiException.forbidden();
        }
        UserRow user = users.findById(session.userId()).orElseThrow(ApiException::invalidSession);
        if (user.authScheme() != AuthScheme.V1) {
            throw ApiException.badRequest(); // already upgraded
        }

        // Shape of everything first: none of it touches the database.
        byte[] authKey = decodeFixed(body.currentAuthKey(), 32).orElseThrow(ApiException::badRequest);
        java.util.Arrays.fill(authKey, (byte) 0);
        byte[] publicKey = decodeFixed(body.publicKey(), 32).orElseThrow(ApiException::badRequest);
        byte[] challenge = decodeFixed(body.challenge(), LoginTranscript.CHALLENGE_BYTES).orElseThrow(ApiException::badRequest);
        byte[] signature = decodeFixed(body.signature(), Ed25519Verifier.SIGNATURE_BYTES).orElseThrow(ApiException::badRequest);
        if (!Ed25519Verifier.isAcceptablePublicKey(publicKey)) {
            throw ApiException.badRequest();
        }
        boolean needsCode = mfa.hasAuthenticatorApp(user.id());
        if (needsCode && (body.mfa() == null || body.mfa().method() == null || body.mfa().code() == null)) {
            throw ApiException.badRequest();
        }

        LocalDateTime now = LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
        String ip = ClientAddress.forStorage(remoteAddress);
        byte[] usernameHash = secrets.usernameHash(user.username());
        if (user.isLocked(now)) {
            throw ApiException.invalidCredentials();
        }
        if (!settings.v1Login().enabled()) {
            // With the v1 login switched off no auth key is accepted for anything, so there is no v1 proof to upgrade with.
            attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.SCHEME_MISMATCH, now);
            throw ApiException.invalidCredentials();
        }

        // 2. The v1 proof.
        if (!hasher.verify(body.currentAuthKey(), user.authHash())) {
            recordFailure(user, usernameHash, ip, AttemptOutcome.BAD_CREDENTIALS, now);
            log.info("Wrong password while upgrading {} from {}", user.username(), ip);
            throw ApiException.invalidCredentials();
        }

        // 3. The challenge, used up before anything else is decided so that a failed attempt burns it.
        if (!challenges.consume(ExchangePurpose.UPGRADE, challenge, user.username(), now)) {
            attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.BAD_CHALLENGE, now);
            throw ApiException.invalidCredentials();
        }

        // 4. The new key must have signed for this request: this challenge, this name, and the account's current salt and cost.
        byte[] transcript = new LoginTranscript(LoginTranscript.Purpose.REGISTER, LoginTranscript.PROTOCOL_VERSION,
                LoginTranscript.SCHEME_SIG, settings.serverId(), user.username(), challenge, publicKey, session.installId() == null ? "" : session.installId(), user.kdfSalt(),
                user.kdf()).encode();
        if (!Ed25519Verifier.verify(publicKey, transcript, signature)) {
            throw ApiException.badRequest();
        }

        // 5. The second factor and the state change, in one transaction: both or neither.
        try {
            tx.executeWithoutResult(status -> {
                if (needsCode && !mfa.checkTypedCode(user.id(), body.mfa().method(), body.mfa().code(), now)) {
                    throw new Rollback(true);
                }
                if (!users.upgradeToV2Pending(user.id(), publicKey, now)) {
                    throw new Rollback(false);
                }
            });
        } catch (Rollback failed) {
            if (failed.secondFactor) {
                recordFailure(user, usernameHash, ip, AttemptOutcome.MFA_FAILED, now);
                log.info("Wrong second factor while upgrading {} from {}", user.username(), ip);
                throw ApiException.invalidCredentials();
            }
            throw ApiException.badRequest(); // the account is no longer on v1: nothing was changed
        }
        log.info("{} registered a v2 key from {}", user.username(), ip);
        return new UpgradeResponse(true, AuthScheme.V2_PENDING.name());
    }

    private void recordFailure(UserRow user, byte[] usernameHash, String ip, AttemptOutcome outcome, LocalDateTime now) {
        tx.executeWithoutResult(status -> {
            users.recordFailure(user.id(), now);
            attempts.insert(usernameHash, user.id(), ip, outcome, now);
        });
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
}
