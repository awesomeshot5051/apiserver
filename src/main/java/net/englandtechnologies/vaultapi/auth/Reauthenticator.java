package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.config.LoginV2Settings;
import net.englandtechnologies.vaultapi.sessionBinding.RequestBinding;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Optional;

/**
 * "Prove you know the password again" for a sensitive change made from a signed-in session. A wrong proof counts as a failed
 * login (the same counter and lockout), so a stolen session cannot be used to guess the password.
 *
 * <p>What counts as proof depends on the account's scheme (docs/LOGIN_V2_PLAN.md):</p>
 * <ul>
 * <li><b>V1</b> accounts send {@code currentAuthKey}, as before. A v2 proof from a V1 account is refused.</li>
 * <li><b>V2_PENDING and V2</b> accounts send a {@link ReauthProof}: a signature over a single-use challenge from
 * {@code POST /v2/auth/reauth/begin}. The first right one on a V2_PENDING account makes it V2, like a first v2 sign-in. {@code currentAuthKey} is <b>refused</b> with the uniform {@code 401 invalid_credentials},
 * so an auth key captured from a v1 login can never change anything on an account that has moved to v2.</li>
 * </ul>
 *
 * <p>Two outcomes are not counted as a wrong password, because they say nothing about guessing it: the proof of the other
 * scheme (nothing was tested), and a challenge that is unknown, used, expired or meant for another purpose or name (otherwise
 * replaying an old message would lock its owner out). Both still end in the uniform {@code 401}, with a different audit row.</p>
 */
@Component
public class Reauthenticator {

    private static final Logger log = LoggerFactory.getLogger(Reauthenticator.class);
    private static final int SIGNATURE_BYTES = Ed25519Verifier.SIGNATURE_BYTES;

    private final UserRepository users;
    private final LoginAttemptRepository attempts;
    private final ServerHasher hasher;
    private final ServerSecrets secrets;
    private final RateLimiters limiters;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final LoginChallengeService challenges;
    private final LoginV2Settings settings;
    private final RequestBinding requestBinding;

    public Reauthenticator(UserRepository users, LoginAttemptRepository attempts, ServerHasher hasher,
                           ServerSecrets secrets, RateLimiters limiters, TransactionTemplate tx, Clock clock,
                           LoginChallengeService challenges, LoginV2Settings settings, RequestBinding requestBinding) {
        this.users = users;
        this.attempts = attempts;
        this.hasher = hasher;
        this.secrets = secrets;
        this.limiters = limiters;
        this.tx = tx;
        this.clock = clock;
        this.challenges = challenges;
        this.settings = settings;
        this.requestBinding = requestBinding;
    }

    /**
     * Applies the per-address login limit, then {@link #check}.
     *
     * @return the challenge the proof used (a v2 account), so a caller that also registers a new key can bind that key to it,
     * or null for a v1 account
     * @throws ApiException bad_request for a malformed proof, invalid_credentials for a wrong, refused or unusable proof or a locked
     *                      account, rate_limited when too many tries came from the address
     */
    public byte[] require(String userId, String currentAuthKey, ReauthProof proof, String remoteAddress) {
        SlidingWindowLimiter.Decision decision = limiters.loginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress));
        if (!decision.allowed()) {
            throw ApiException.rateLimited(decision.retryAfterSeconds());
        }
        return check(userId, currentAuthKey, proof, remoteAddress);
    }

    /**
     * Like {@link #require} for a caller that has already applied its own rate limit.
     */
    public byte[] check(String userId, String currentAuthKey, ReauthProof proof, String remoteAddress) {
        LocalDateTime now = LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
        UserRow user = users.findById(userId).orElseThrow(ApiException::invalidSession);
        if (user.isLocked(now)) {
            throw ApiException.invalidCredentials();
        }
        String ip = ClientAddress.forStorage(remoteAddress);
        byte[] usernameHash = secrets.usernameHash(user.username());
        return user.authScheme() == AuthScheme.V1
                ? checkV1(user, currentAuthKey, proof, ip, usernameHash, now)
                : checkV2(user, currentAuthKey, proof, ip, usernameHash, now);
    }

    // ------------------------------------------------------------------ v1 accounts

    private byte[] checkV1(UserRow user, String currentAuthKey, ReauthProof proof, String ip, byte[] usernameHash, LocalDateTime now) {
        if (proof != null || !settings.v1Login().enabled()) {
            // A v2 proof means nothing for an account without a v2 key, and with the v1 login switched off no auth key is
            // accepted for anything. Nothing was tested, so nothing is counted.
            throw refused(user, ip, usernameHash, now);
        }
        if (currentAuthKey == null || currentAuthKey.length() > 64 || !isKey(currentAuthKey)) {
            throw ApiException.badRequest();
        }
        if (!hasher.verify(currentAuthKey, user.authHash())) {
            recordWrongProof(user, ip, usernameHash, now);
            log.info("Wrong password while changing security settings for {} from {}", user.username(), ip);
            throw ApiException.invalidCredentials();
        }
        return null;
    }

    // ------------------------------------------------------------------ v2 accounts

    private byte[] checkV2(UserRow user, String currentAuthKey, ReauthProof proof, String ip, byte[] usernameHash, LocalDateTime now) {
        if (currentAuthKey != null) {
            // The whole point: an auth key is never accepted for an account that has a v2 key, whatever it is.
            throw refused(user, ip, usernameHash, now);
        }
        if (proof == null) {
            throw ApiException.badRequest();
        }
        byte[] challenge = decodeFixed(proof.challenge(), LoginTranscript.CHALLENGE_BYTES).orElseThrow(ApiException::badRequest);
        byte[] signature = decodeFixed(proof.signature(), SIGNATURE_BYTES).orElseThrow(ApiException::badRequest);
        if (!settings.active() || user.sigPublicKey() == null) {
            throw refused(user, ip, usernameHash, now);
        }

        // Use the challenge up first, so a failed attempt burns it and a second try with the same message finds nothing.
        boolean challengeOk = challenges.consume(ExchangePurpose.REAUTH, challenge, user.username(), now);
        byte[] transcript = new LoginTranscript(LoginTranscript.Purpose.REAUTH, LoginTranscript.PROTOCOL_VERSION,
                LoginTranscript.SCHEME_SIG, settings.serverId(), user.username(), challenge, user.sigPublicKey(),
                requestBinding.sessionThumbprint(), user.kdfSalt(), user.kdf()).encode();
        boolean signatureOk = Ed25519Verifier.verify(user.sigPublicKey(), transcript, signature);

        if (!challengeOk) {
            attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.BAD_CHALLENGE, now);
            throw ApiException.invalidCredentials();
        }
        if (!signatureOk) {
            recordWrongProof(user, ip, usernameHash, now);
            log.info("Wrong v2 proof while changing security settings for {} from {}", user.username(), ip);
            throw ApiException.invalidCredentials();
        }
        // A right proof of the password with the account's key shows that v2 works end to end for it, which is what a first v2 sign-in
        // shows. An account that signs in with a passkey alone can never make that sign-in (the password login is refused for it), so
        // without this it would stay V2_PENDING for good, with its v1 hash kept for good.
        if (user.authScheme() == AuthScheme.V2_PENDING && users.markV2Active(user.id(), now)) {
            log.info("{} proved the password with its v2 key for the first time, v1 is now refused for the account", user.username());
        }
        return challenge;
    }

    /**
     * Checks the proof of possession of a new key that arrives with a password change: the new key must have signed the
     * {@code etvg-register-v2} transcript that holds the challenge of the proof just accepted, the new salt and the new cost.
     * That ties the new key to this request, so a captured signature cannot register it again or elsewhere.
     */
    public boolean newKeyIsHeld(UserRow user, byte[] challenge, byte[] newPublicKey, byte[] newSalt, KdfParams newKdf, byte[] signature) {
        if (!Ed25519Verifier.isAcceptablePublicKey(newPublicKey) || signature == null || signature.length != SIGNATURE_BYTES) {
            return false;
        }
        byte[] transcript = new LoginTranscript(LoginTranscript.Purpose.REGISTER, LoginTranscript.PROTOCOL_VERSION,
                LoginTranscript.SCHEME_SIG, settings.serverId(), user.username(), challenge, newPublicKey,
                requestBinding.sessionThumbprint(), newSalt, newKdf).encode();
        return Ed25519Verifier.verify(newPublicKey, transcript, signature);
    }

    // ------------------------------------------------------------------ helpers

    /** Nothing about the password was tested: audit it, count nothing, and give the uniform answer. */
    private ApiException refused(UserRow user, String ip, byte[] usernameHash, LocalDateTime now) {
        attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.SCHEME_MISMATCH, now);
        return ApiException.invalidCredentials();
    }

    /** One transaction, so a wrong proof costs exactly one database commit, like a wrong login. */
    private void recordWrongProof(UserRow user, String ip, byte[] usernameHash, LocalDateTime now) {
        tx.executeWithoutResult(status -> {
            users.recordFailure(user.id(), now);
            attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.BAD_CREDENTIALS, now);
        });
    }

    private static boolean isKey(String text) {
        try {
            return Base64.getUrlDecoder().decode(text).length == 32;
        } catch (IllegalArgumentException e) {
            return false;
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
}
