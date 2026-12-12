package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;

/**
 * "Prove you know the password again" for a sensitive change made from a signed-in session. The client
 * sends the auth key derived from the current password. A wrong key counts as a failed login (the same
 * counter and lockout), so a stolen session cannot be used to guess the password.
 */
@Component
public class Reauthenticator {

    private static final Logger log = LoggerFactory.getLogger(Reauthenticator.class);

    private final UserRepository users;
    private final LoginAttemptRepository attempts;
    private final ServerHasher hasher;
    private final ServerSecrets secrets;
    private final RateLimiters limiters;
    private final TransactionTemplate tx;
    private final Clock clock;

    public Reauthenticator(UserRepository users, LoginAttemptRepository attempts, ServerHasher hasher,
                           ServerSecrets secrets, RateLimiters limiters, TransactionTemplate tx, Clock clock) {
        this.users = users;
        this.attempts = attempts;
        this.hasher = hasher;
        this.secrets = secrets;
        this.limiters = limiters;
        this.tx = tx;
        this.clock = clock;
    }

    /**
     * @throws ApiException bad_request for a malformed key, invalid_credentials for a wrong key or a locked
     *                      account, rate_limited when too many tries came from the address
     */
    public void require(String userId, String currentAuthKey, String remoteAddress) {
        SlidingWindowLimiter.Decision decision = limiters.loginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress));
        if (!decision.allowed()) {
            throw ApiException.rateLimited(decision.retryAfterSeconds());
        }
        if (currentAuthKey == null || currentAuthKey.length() > 64 || !isKey(currentAuthKey)) {
            throw ApiException.badRequest();
        }
        LocalDateTime now = LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
        UserRow user = users.findById(userId).orElseThrow(ApiException::invalidSession);
        if (user.isLocked(now)) {
            throw ApiException.invalidCredentials();
        }
        if (!hasher.verify(currentAuthKey, user.authHash())) {
            String ip = ClientAddress.forStorage(remoteAddress);
            byte[] usernameHash = secrets.usernameHash(user.username());
            tx.executeWithoutResult(status -> {
                users.recordFailure(user.id(), now);
                attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.BAD_CREDENTIALS, now);
            });
            log.info("Wrong password while changing security settings for {} from {}", user.username(), ip);
            throw ApiException.invalidCredentials();
        }
    }

    private static boolean isKey(String text) {
        try {
            return Base64.getUrlDecoder().decode(text).length == 32;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
