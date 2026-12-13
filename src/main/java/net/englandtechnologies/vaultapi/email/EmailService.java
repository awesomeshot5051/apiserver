package net.englandtechnologies.vaultapi.email;

import net.englandtechnologies.vaultapi.auth.AuthDtos.OkResponse;
import net.englandtechnologies.vaultapi.auth.AuthService;
import net.englandtechnologies.vaultapi.auth.RateLimiters;
import net.englandtechnologies.vaultapi.auth.Reauthenticator;
import net.englandtechnologies.vaultapi.auth.ServerSecrets;
import net.englandtechnologies.vaultapi.auth.SlidingWindowLimiter;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.CodeRequest;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.EmailChangeRequest;
import net.englandtechnologies.vaultapi.mfa.MfaRepository;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;

/**
 * The email address of an account and proof that it is the person's: a six digit code is mailed and typed
 * back. Verification is not required to sign in. It exists so a later password reset can trust the address.
 *
 * <ul>
 * <li>A code is good for 30 minutes and for five wrong tries, and only a keyed hash of it is stored.</li>
 * <li>A new code can be requested once a minute.</li>
 * <li>Changing the address needs the password again and clears the verified mark.</li>
 * <li>Without mail configured nothing is sent, and asking for a code answers {@code service_unavailable}.</li>
 * </ul>
 */
@Service
public class EmailService {

    private static final Logger log = LoggerFactory.getLogger(EmailService.class);
    private static final Duration CODE_LIFETIME = Duration.ofMinutes(30);
    private static final Duration RESEND_INTERVAL = Duration.ofMinutes(1);
    private static final int MAX_TRIES = 5;

    private final MfaRepository repo;
    private final AuthService auth;
    private final Reauthenticator reauth;
    private final EmailSender sender;
    private final ServerSecrets secrets;
    private final RateLimiters limiters;
    private final SecureRandom random;
    private final Clock clock;

    public EmailService(MfaRepository repo, AuthService auth, Reauthenticator reauth, EmailSender sender,
                        ServerSecrets secrets, RateLimiters limiters, SecureRandom random, Clock clock) {
        this.repo = repo;
        this.auth = auth;
        this.reauth = reauth;
        this.sender = sender;
        this.secrets = secrets;
        this.limiters = limiters;
        this.random = random;
        this.clock = clock;
    }

    /**
     * Mails a code to a freshly registered account. Best effort: a failure is only logged, the account stays.
     */
    public void sendRegistrationCode(String userId, String email) {
        try {
            issueAndSend(userId, email, now());
        } catch (RuntimeException e) {
            log.warn("Could not send the first verification code: {}", e.getClass().getSimpleName());
        }
    }

    public OkResponse change(String authorization, EmailChangeRequest body, String remoteAddress) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        AuthService.AuthenticatedSession session = auth.authenticateForSecuritySetup(authorization);
        if (session.isImpersonated()) {
            throw ApiException.forbidden();
        }
        if (body == null) {
            throw ApiException.badRequest();
        }
        String email = EmailAddress.normalize(body.email()).orElseThrow(ApiException::badRequest);
        reauth.require(session.userId(), body.currentAuthKey(), body.reauth(), remoteAddress);
        LocalDateTime now = now();
        try {
            repo.setEmail(session.userId(), email, now);
        } catch (DuplicateKeyException e) {
            throw ApiException.emailTaken();
        }
        repo.deleteEmailCode(session.userId());
        log.info("Email address changed for account {}", session.userId());
        if (sender.available()) {
            issueAndSend(session.userId(), email, now);
        }
        return new OkResponse(true);
    }

    public OkResponse sendCode(String authorization, String remoteAddress) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        AuthService.AuthenticatedSession session = auth.authenticateForSecuritySetup(authorization);
        if (session.isImpersonated()) {
            throw ApiException.forbidden();
        }
        MfaRepository.Contact contact = repo.contact(session.userId());
        if (contact.email() == null || contact.verified()) {
            throw ApiException.badRequest();
        }
        if (!sender.available()) {
            throw ApiException.unavailable();
        }
        LocalDateTime now = now();
        repo.findEmailCode(session.userId()).ifPresent(existing -> {
            LocalDateTime next = existing.sentAt().plus(RESEND_INTERVAL);
            if (next.isAfter(now)) {
                throw ApiException.rateLimited(Math.max(1, Duration.between(now, next).toSeconds()));
            }
        });
        issueAndSend(session.userId(), contact.email(), now);
        return new OkResponse(true);
    }

    public OkResponse verify(String authorization, CodeRequest body, String remoteAddress) {
        throttle(limiters.loginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        AuthService.AuthenticatedSession session = auth.authenticateForSecuritySetup(authorization);
        if (session.isImpersonated()) {
            throw ApiException.forbidden();
        }
        if (!consumeCode(session.userId(), body == null ? null : body.code(), now())) {
            throw ApiException.badRequest();
        }
        return new OkResponse(true);
    }

    /**
     * @return true if the server can send mail, so a new registration can be asked to confirm its address
     */
    public boolean available() {
        return sender.available();
    }

    /**
     * Checks a typed code against the one mailed to the account's current address. A right code marks the
     * address verified and is used up. Five wrong tries or 30 minutes kill the code.
     */
    public boolean consumeCode(String userId, String rawCode, LocalDateTime now) {
        String typed = rawCode == null ? "" : rawCode.replaceAll("\\s", "");
        if (!typed.matches("\\d{6}")) {
            return false;
        }
        MfaRepository.EmailCode stored = repo.findEmailCode(userId).orElse(null);
        if (stored == null) {
            return false;
        }
        MfaRepository.Contact contact = repo.contact(userId);
        if (stored.expiresAt().isBefore(now) || stored.attempts() >= MAX_TRIES || !stored.email().equals(contact.email())) {
            repo.deleteEmailCode(userId);
            return false;
        }
        byte[] given = secrets.emailCodeHash(userId, stored.email(), typed);
        if (!MessageDigest.isEqual(given, stored.codeHash())) {
            repo.countEmailCodeFailure(userId);
            return false;
        }
        repo.markEmailVerified(userId, stored.email(), now);
        repo.deleteEmailCode(userId);
        log.info("Email address verified for account {}", userId);
        return true;
    }

    private void issueAndSend(String userId, String email, LocalDateTime now) {
        if (!sender.available()) {
            return;
        }
        String code = String.format("%06d", random.nextInt(1_000_000));
        repo.saveEmailCode(userId, email, secrets.emailCodeHash(userId, email, code), now, now.plus(CODE_LIFETIME));
        String text = "Your ETVaultGuard verification code is " + code + "\n\n"
                + "It works for 30 minutes. If you did not ask for it, you can ignore this message; "
                + "nobody can use the code without your password.\n";
        sender.send(email, "Your ETVaultGuard verification code", text);
        // The result is not awaited: the person asks for another code if it never arrives.
        log.info("Verification code issued for account {}", userId);
    }

    private static void throttle(SlidingWindowLimiter.Decision decision) {
        if (!decision.allowed()) {
            throw ApiException.rateLimited(decision.retryAfterSeconds());
        }
    }

    private LocalDateTime now() {
        return LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
    }
}
