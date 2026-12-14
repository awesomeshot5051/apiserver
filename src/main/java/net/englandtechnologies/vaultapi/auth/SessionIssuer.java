package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.access.PolicyEngine;
import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.admin.SystemSettingsRepository;
import net.englandtechnologies.vaultapi.auth.AuthDtos.LoginResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.UserInfo;
import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Base64;

/**
 * The last step of every sign-in: clears the failure counters, creates the session, writes the audit row
 * and builds the response. Used by the password-only login and by the second-factor endpoints, so a
 * session is created in exactly one place and looks the same however the person proved who they are.
 */
@Component
public class SessionIssuer {

    private static final Logger log = LoggerFactory.getLogger(SessionIssuer.class);
    private static final int TOKEN_BYTES = 32;

    private final UserRepository users;
    private final SessionRepository sessions;
    private final LoginAttemptRepository attempts;
    private final PolicyEngine policies;
    private final AccountRepository accounts;
    private final SystemSettingsRepository settings;
    private final VaultProperties.Session sessionConfig;
    private final SecureRandom random;
    private final MfaPolicy mfaPolicy;

    public SessionIssuer(UserRepository users, SessionRepository sessions, LoginAttemptRepository attempts,
                         PolicyEngine policies, AccountRepository accounts, SystemSettingsRepository settings,
                         VaultProperties properties, SecureRandom random, MfaPolicy mfaPolicy) {
        this.users = users;
        this.sessions = sessions;
        this.attempts = attempts;
        this.policies = policies;
        this.accounts = accounts;
        this.settings = settings;
        this.sessionConfig = properties.session();
        this.random = random;
        this.mfaPolicy = mfaPolicy;
    }

    /**
     * @param upgradedHash a replacement verifier hash, or null to keep the stored one
     * @param installId    the thumbprint of the install key the session is bound to (from {@code BindingPolicy}), or null for an
     *                     unbound session. A required argument, so no sign-in can create a session and forget to decide.
     */
    public LoginResponse issue(UserRow user, String ip, byte[] usernameHash, String upgradedHash, String installId,
                               LocalDateTime now) {
        users.recordSuccess(user.id(), now, upgradedHash);

        String token = newToken();
        LocalDateTime idleExpires = now.plus(sessionConfig.idleTimeout());
        LocalDateTime absoluteExpires = now.plus(sessionConfig.absoluteLifetime());
        sessions.insert(sha256(token), user.id(), now, idleExpires.isBefore(absoluteExpires) ? idleExpires : absoluteExpires,
                absoluteExpires, ip, null, installId);
        attempts.insert(usernameHash, user.id(), ip, AttemptOutcome.SUCCESS, now);
        log.info("Login succeeded for {} from {}", user.username(), ip);

        return new LoginResponse(true, token, absoluteExpires.toInstant(ZoneOffset.UTC).toEpochMilli(),
                (int) sessionConfig.idleTimeout().toSeconds(),
                new UserInfo(user.id(), user.username(), user.displayName(),
                        user.mustChangePassword() || settings.passwordExpired(user.id(), now),
                        accounts.roleOf(user.id()).name(), mfaPolicy.setupRequired(user)),
                policies.allowedActions(user.id()));
    }

    private String newToken() {
        byte[] bytes = new byte[TOKEN_BYTES];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static byte[] sha256(String text) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
