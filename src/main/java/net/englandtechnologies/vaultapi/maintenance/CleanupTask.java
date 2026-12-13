package net.englandtechnologies.vaultapi.maintenance;

import net.englandtechnologies.vaultapi.auth.AuthExchangeRepository;
import net.englandtechnologies.vaultapi.auth.LoginAttemptRepository;
import net.englandtechnologies.vaultapi.auth.RateLimiters;
import net.englandtechnologies.vaultapi.auth.SessionRepository;
import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;

/**
 * Housekeeping: removes ended sessions and old audit rows, and trims the in-memory limiters.
 * Not created in command mode (see {@code VaultApiApplication}).
 */
@Component
@ConditionalOnProperty(prefix = "vault.maintenance", name = "enabled", havingValue = "true", matchIfMissing = true)
public class CleanupTask {

    private static final Logger log = LoggerFactory.getLogger(CleanupTask.class);

    private final SessionRepository sessions;
    private final LoginAttemptRepository attempts;
    private final net.englandtechnologies.vaultapi.mfa.MfaRepository mfa;
    private final AuthExchangeRepository exchanges;
    private final net.englandtechnologies.vaultapi.auth.UserRepository users;
    private final net.englandtechnologies.vaultapi.config.LoginV2Settings loginSettings;
    private final RateLimiters limiters;
    private final VaultProperties.Limits limits;
    private final Clock clock;

    public CleanupTask(SessionRepository sessions, LoginAttemptRepository attempts,
                       net.englandtechnologies.vaultapi.mfa.MfaRepository mfa, AuthExchangeRepository exchanges,
                       net.englandtechnologies.vaultapi.auth.UserRepository users,
                       net.englandtechnologies.vaultapi.config.LoginV2Settings loginSettings,
                       RateLimiters limiters, VaultProperties properties, Clock clock) {
        this.sessions = sessions;
        this.attempts = attempts;
        this.mfa = mfa;
        this.exchanges = exchanges;
        this.users = users;
        this.loginSettings = loginSettings;
        this.limiters = limiters;
        this.limits = properties.limits();
        this.clock = clock;
    }

    @Scheduled(fixedDelayString = "PT1H", initialDelayString = "PT2M")
    public void purge() {
        LocalDateTime now = LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
        try {
            // Keep ended sessions for a day, then delete them.
            int s = sessions.purgeEndedBefore(now.minusDays(1));
            int a = attempts.purgeOlderThan(now.minus(limits.attemptRetention()));
            int m = mfa.purgeExpired(now);
            // A challenge is useless a minute after it was made. Keep them a few minutes for the audit trail, then delete.
            int x = exchanges.purgeExpiredBefore(now.minusMinutes(5));
            // The v1 hash of an account that moved to v2 is kept for a while so the move can be rolled back, then cleared.
            int h = users.clearExpiredV1Hashes(now.minus(loginSettings.loginV2().v1HashRetention()));
            if (s > 0 || a > 0 || m > 0 || x > 0 || h > 0) {
                log.info("Cleanup removed {} sessions, {} login attempts, {} expired second-factor rows and {} expired login challenges, "
                        + "and cleared {} v1 hashes of accounts that moved to v2", s, a, m, x, h);
            }
        } catch (RuntimeException e) {
            log.warn("Cleanup failed: {}", e.getClass().getSimpleName());
        }
    }

    @Scheduled(fixedDelayString = "PT1M", initialDelayString = "PT1M")
    public void trimLimiters() {
        limiters.cleanup();
    }
}
