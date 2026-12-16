package net.englandtechnologies.vaultapi.mfa;

import net.englandtechnologies.vaultapi.admin.SystemSettingsRepository;
import net.englandtechnologies.vaultapi.auth.AttemptOutcome;
import net.englandtechnologies.vaultapi.auth.MfaPolicy;
import net.englandtechnologies.vaultapi.auth.AuthDtos.LoginResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.OkResponse;
import net.englandtechnologies.vaultapi.auth.AuthService;
import net.englandtechnologies.vaultapi.auth.ClientAddress;
import net.englandtechnologies.vaultapi.auth.LoginAttemptRepository;
import net.englandtechnologies.vaultapi.auth.RateLimiters;
import net.englandtechnologies.vaultapi.auth.Reauthenticator;
import net.englandtechnologies.vaultapi.auth.ServerSecrets;
import net.englandtechnologies.vaultapi.auth.SessionIssuer;
import net.englandtechnologies.vaultapi.auth.SlidingWindowLimiter;
import net.englandtechnologies.vaultapi.auth.UserRepository;
import net.englandtechnologies.vaultapi.auth.UserRow;
import net.englandtechnologies.vaultapi.email.EmailSender;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.PasskeyInfo;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.RecoveryCodesResponse;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.SecurityStatusResponse;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.TotpBeginResponse;
import net.englandtechnologies.vaultapi.sessionBinding.BindingPolicy;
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
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

/**
 * Second factors: the second step of signing in, and managing them from a signed-in session.
 *
 * <p>Rules enforced here:</p>
 * <ul>
 * <li>A wrong second factor counts like a wrong password: the same failure counter and lockout. After five
 * wrong tries the challenge is destroyed and the person starts again with the password.</li>
 * <li>Every failure is the same {@code invalid_credentials}, and a missing, expired or used-up challenge
 * looks the same as a wrong code.</li>
 * <li>A TOTP step and a recovery code can each be used once.</li>
 * <li>Changing a factor needs the password again (the auth key), counted as a login attempt if wrong, so a
 * stolen session cannot lock the owner out or add the thief's own device.</li>
 * <li>A switched-user session never touches the real user's factors.</li>
 * </ul>
 */
@Service
public class MfaService {

    private static final Logger log = LoggerFactory.getLogger(MfaService.class);
    static final String ISSUER = "ETVaultGuard";
    private static final int MAX_CHALLENGE_FAILURES = 5;

    private final MfaRepository mfa;
    private final AuthService auth;
    private final SessionIssuer issuer;
    private final Reauthenticator reauth;
    private final UserRepository users;
    private final LoginAttemptRepository attempts;
    private final ServerSecrets secrets;
    private final SecretBox box;
    private final PasskeyService passkeys;
    private final EmailSender email;
    private final RateLimiters limiters;
    private final MfaPolicy mfaPolicy;
    private final SystemSettingsRepository settings;
    private final TransactionTemplate tx;
    private final SecureRandom random;
    private final Clock clock;
    private final BindingPolicy binding;

    public MfaService(MfaRepository mfa, AuthService auth, SessionIssuer issuer, Reauthenticator reauth, UserRepository users,
                      LoginAttemptRepository attempts, ServerSecrets secrets, SecretBox box,
                      PasskeyService passkeys, EmailSender email, RateLimiters limiters,
                      MfaPolicy mfaPolicy, SystemSettingsRepository settings,
                      TransactionTemplate tx, SecureRandom random, Clock clock, BindingPolicy binding) {
        this.binding = binding;
        this.mfaPolicy = mfaPolicy;
        this.settings = settings;
        this.mfa = mfa;
        this.auth = auth;
        this.issuer = issuer;
        this.reauth = reauth;
        this.users = users;
        this.attempts = attempts;
        this.secrets = secrets;
        this.box = box;
        this.passkeys = passkeys;
        this.email = email;
        this.limiters = limiters;
        this.tx = tx;
        this.random = random;
        this.clock = clock;
    }

    // ================================================================== signing in: the second step

    /**
     * Completes a sign-in with an authenticator-app code or a recovery code.
     */
    public LoginResponse verifyLogin(String mfaToken, String method, String code, String remoteAddress) {
        throttle(limiters.loginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        if (method == null || code == null || code.length() > 64) {
            throw ApiException.badRequest();
        }
        String ip = ClientAddress.forStorage(remoteAddress);
        LocalDateTime now = now();
        Pending pending = pending(mfaToken, now);
        String installId = binding.installIdForSecondStep(pending.installId());

        boolean ok;
        switch (method) {
            case "totp" -> ok = checkTotp(pending.user().id(), code, now);
            case "recovery" -> ok = checkRecovery(pending.user().id(), code, now);
            default -> throw ApiException.badRequest();
        }
        if (!ok) {
            failSecondStep(pending, ip, now);
            throw ApiException.invalidCredentials();
        }
        mfa.deleteChallenge(pending.tokenHash());
        return issuer.issue(pending.user(), ip, secrets.usernameHash(pending.user().username()), null, installId, now);
    }

    /**
     * Starts the passkey step: the app opens the returned address in the person's web browser.
     */
    public MfaDtos.CeremonyResponse startPasskeyLogin(String mfaToken, String remoteAddress) {
        throttle(limiters.loginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        LocalDateTime now = now();
        Pending pending = pending(mfaToken, now);
        if (!passkeys.available() || mfa.passkeyCount(pending.user().id()) == 0) {
            throw ApiException.badRequest();
        }
        return passkeys.beginLogin(pending.user(), pending.tokenHash(), ClientAddress.forStorage(remoteAddress), now);
    }

    /**
     * Asked repeatedly by the app while the browser works. Returns a session once the passkey was accepted.
     *
     * @return a {@link LoginResponse} when done, otherwise a {@link MfaDtos.PendingResponse}
     */
    public Object pollPasskeyLogin(String mfaToken, String ceremonyId, String remoteAddress) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        String ip = ClientAddress.forStorage(remoteAddress);
        LocalDateTime now = now();
        Pending pending = pending(mfaToken, now);
        String installId = binding.installIdForSecondStep(pending.installId());
        PasskeyService.LoginPoll poll = passkeys.pollLogin(ceremonyId, pending.tokenHash(), now);
        return switch (poll) {
            case PENDING -> new MfaDtos.PendingResponse(true, "PENDING");
            case FAILED -> {
                failSecondStep(pending, ip, now);
                throw ApiException.invalidCredentials();
            }
            case DONE -> {
                mfa.deleteChallenge(pending.tokenHash());
                yield issuer.issue(pending.user(), ip, secrets.usernameHash(pending.user().username()), null, installId, now);
            }
        };
    }

    private record Pending(UserRow user, byte[] tokenHash, String installId) {
    }

    /**
     * Finds the account a challenge belongs to. A missing, expired or used-up challenge, or an account that
     * cannot sign in, is the same {@code invalid_credentials}.
     */
    private Pending pending(String mfaToken, LocalDateTime now) {
        byte[] tokenHash = tokenHash(mfaToken).orElseThrow(ApiException::invalidCredentials);
        MfaRepository.Challenge challenge = mfa.findChallenge(tokenHash, now).orElseThrow(ApiException::invalidCredentials);
        UserRow user = users.findById(challenge.userId()).orElse(null);
        if (user == null || !user.isActive() || user.isLocked(now) || challenge.attempts() >= MAX_CHALLENGE_FAILURES) {
            mfa.deleteChallenge(tokenHash);
            throw ApiException.invalidCredentials();
        }
        return new Pending(user, tokenHash, challenge.installId());
    }

    private void failSecondStep(Pending pending, String ip, LocalDateTime now) {
        byte[] usernameHash = secrets.usernameHash(pending.user().username());
        tx.executeWithoutResult(status -> {
            users.recordFailure(pending.user().id(), now);
            attempts.insert(usernameHash, pending.user().id(), ip, AttemptOutcome.MFA_FAILED, now);
        });
        if (mfa.countChallengeFailure(pending.tokenHash()) >= MAX_CHALLENGE_FAILURES) {
            mfa.deleteChallenge(pending.tokenHash());
        }
        log.info("Failed second factor for {} from {}", pending.user().username(), ip);
    }

    /**
     * @return true if the account has an authenticator app that is turned on, so a sensitive change that asks for a second factor
     * again can be answered with a typed code (an account with only passkeys cannot type one: its session already came through one)
     */
    public boolean hasAuthenticatorApp(String userId) {
        return mfa.findTotp(userId).filter(MfaRepository.TotpRow::confirmed).isPresent();
    }

    /**
     * Checks a code typed by a person who is already signed in, and uses it up (an authenticator step is accepted once, a recovery
     * code works once). It records nothing about failures: the caller decides what a wrong code costs.
     *
     * @param method {@code totp} or {@code recovery}; anything else is wrong
     */
    public boolean checkTypedCode(String userId, String method, String code, LocalDateTime now) {
        if (method == null || code == null || code.length() > 64) {
            return false;
        }
        return switch (method) {
            case "totp" -> checkTotp(userId, code, now);
            case "recovery" -> checkRecovery(userId, code, now);
            default -> false;
        };
    }

    private boolean checkTotp(String userId, String code, LocalDateTime now) {
        Optional<MfaRepository.TotpRow> row = mfa.findTotp(userId).filter(MfaRepository.TotpRow::confirmed);
        if (row.isEmpty()) {
            return false;
        }
        byte[] secret = box.open(userId, row.get().secretEnc());
        try {
            long step = Totp.verify(secret, code, now.toEpochSecond(ZoneOffset.UTC), row.get().lastStep());
            return step >= 0 && mfa.advanceTotpStep(userId, step);
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    private boolean checkRecovery(String userId, String code, LocalDateTime now) {
        String normalized = RecoveryCodes.normalize(code);
        return normalized != null && mfa.useRecoveryCode(userId, secrets.recoveryCodeHash(userId, normalized), now);
    }

    // ================================================================== managing factors (signed in)

    public SecurityStatusResponse status(String authorization, String remoteAddress) {
        Account a = account(authorization, remoteAddress, false);
        MfaRepository.Contact contact = mfa.contact(a.userId());
        List<PasskeyInfo> keys = mfa.passkeys(a.userId()).stream().map(MfaService::info).toList();
        return new SecurityStatusResponse(true, contact.email(), contact.verified(), email.available(),
                mfa.findTotp(a.userId()).filter(MfaRepository.TotpRow::confirmed).isPresent(),
                mfa.unusedRecoveryCodes(a.userId()), passkeys.available(), keys, mfaPolicy.requiredFor(a.user()),
                a.user().passkeyLogin(), passkeys.available() && settings.passkeyLoginAllowed(), a.user().authScheme().name());
    }

    /**
     * Creates a secret for an authenticator app. It does nothing until {@link #confirmTotp} proves the app
     * shows the right codes, so a mistake cannot lock anyone out.
     */
    public TotpBeginResponse beginTotp(String authorization, MfaDtos.ReauthRequest body, String remoteAddress) {
        Account a = account(authorization, remoteAddress, true);
        reauthenticate(a, body == null ? null : body.currentAuthKey(), body == null ? null : body.reauth(), remoteAddress);
        if (mfa.findTotp(a.userId()).filter(MfaRepository.TotpRow::confirmed).isPresent()) {
            throw ApiException.badRequest(); // turn it off first
        }
        byte[] secret = Totp.newSecret(random);
        try {
            mfa.saveUnconfirmedTotp(a.userId(), box.seal(a.userId(), secret), now());
            return new TotpBeginResponse(true, Totp.toBase32(secret), Totp.otpauthUri(ISSUER, a.user().username(), secret));
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /**
     * Activates the authenticator app after a correct code. Returns recovery codes if this is the account's
     * first second factor.
     */
    public RecoveryCodesResponse confirmTotp(String authorization, MfaDtos.CodeRequest body, String remoteAddress) {
        Account a = account(authorization, remoteAddress, true);
        throttle(limiters.loginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        if (body == null || body.code() == null) {
            throw ApiException.badRequest();
        }
        MfaRepository.TotpRow row = mfa.findTotp(a.userId()).filter(r -> !r.confirmed()).orElseThrow(ApiException::badRequest);
        byte[] secret = box.open(a.userId(), row.secretEnc());
        long step;
        try {
            step = Totp.verify(secret, body.code(), now().toEpochSecond(ZoneOffset.UTC), 0);
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
        if (step < 0 || !mfa.confirmTotp(a.userId(), step, now())) {
            throw ApiException.badRequest();
        }
        log.info("Authenticator app enabled for {}", a.user().username());
        return new RecoveryCodesResponse(true, ensureRecoveryCodes(a.userId()));
    }

    public OkResponse disableTotp(String authorization, MfaDtos.ReauthRequest body, String remoteAddress) {
        Account a = account(authorization, remoteAddress, true);
        reauthenticate(a, body == null ? null : body.currentAuthKey(), body == null ? null : body.reauth(), remoteAddress);
        if (mfaPolicy.requiredFor(a.user()) && mfa.passkeyCount(a.userId()) == 0) {
            throw ApiException.forbidden(); // a required second factor cannot be removed
        }
        mfa.deleteTotp(a.userId());
        dropRecoveryCodesIfNoFactor(a.userId());
        log.info("Authenticator app disabled for {}", a.user().username());
        return new OkResponse(true);
    }

    /**
     * Replaces the recovery codes with ten new ones; the old ones stop working.
     */
    public RecoveryCodesResponse newRecoveryCodes(String authorization, MfaDtos.ReauthRequest body, String remoteAddress) {
        Account a = account(authorization, remoteAddress, true);
        reauthenticate(a, body == null ? null : body.currentAuthKey(), body == null ? null : body.reauth(), remoteAddress);
        if (!mfa.hasSecondFactor(a.userId())) {
            throw ApiException.badRequest(); // recovery codes only mean something next to a factor
        }
        return new RecoveryCodesResponse(true, replaceRecoveryCodes(a.userId()));
    }

    // ------------------------------------------------------------------ passkeys

    public MfaDtos.CeremonyResponse beginPasskey(String authorization, MfaDtos.PasskeyBeginRequest body, String remoteAddress) {
        Account a = account(authorization, remoteAddress, true);
        if (body == null) {
            throw ApiException.badRequest();
        }
        reauthenticate(a, body.currentAuthKey(), body.reauth(), remoteAddress);
        if (!passkeys.available()) {
            throw ApiException.unavailable();
        }
        String name = body.name() == null ? "" : body.name().trim();
        if (name.isEmpty()) {
            name = "Passkey";
        }
        if (name.length() > 64 || name.codePoints().anyMatch(Character::isISOControl) || mfa.passkeyCount(a.userId()) >= 10) {
            throw ApiException.badRequest();
        }
        return passkeys.beginRegistration(a.user(), name, now());
    }

    public MfaDtos.PasskeyPollResponse pollPasskey(String authorization, MfaDtos.CeremonyPollRequest body, String remoteAddress) {
        Account a = account(authorization, remoteAddress, true);
        if (body == null) {
            throw ApiException.badRequest();
        }
        PasskeyService.RegistrationPoll poll = passkeys.pollRegistration(body.ceremonyId(), a.userId(), now());
        if (poll.status().equals("PENDING")) {
            return new MfaDtos.PasskeyPollResponse(true, "PENDING", null, List.of());
        }
        if (poll.status().equals("FAILED")) {
            return new MfaDtos.PasskeyPollResponse(true, "FAILED", null, List.of());
        }
        List<String> codes = ensureRecoveryCodes(a.userId());
        log.info("Passkey added for {}", a.user().username());
        return new MfaDtos.PasskeyPollResponse(true, "DONE", info(poll.passkey()), codes);
    }

    public OkResponse deletePasskey(String authorization, String passkeyId, MfaDtos.PasskeyDeleteRequest body, String remoteAddress) {
        Account a = account(authorization, remoteAddress, true);
        reauthenticate(a, body == null ? null : body.currentAuthKey(), body == null ? null : body.reauth(), remoteAddress);
        boolean otherFactor = mfa.passkeyCount(a.userId()) > 1
                || mfa.findTotp(a.userId()).filter(MfaRepository.TotpRow::confirmed).isPresent();
        if (mfaPolicy.requiredFor(a.user()) && !otherFactor) {
            throw ApiException.forbidden(); // a required second factor cannot be removed
        }
        if (!mfa.deletePasskey(a.userId(), passkeyId == null ? "" : passkeyId)) {
            throw ApiException.badRequest();
        }
        if (mfa.passkeyCount(a.userId()) == 0) {
            mfa.setPasskeyLogin(a.userId(), false); // nothing left to sign in with
        }
        dropRecoveryCodesIfNoFactor(a.userId());
        log.info("Passkey removed for {}", a.user().username());
        return new OkResponse(true);
    }

    // ------------------------------------------------------------------ signing in with a passkey alone

    public MfaDtos.PasswordlessStartResponse startPasswordless(String remoteAddress) {
        throttle(limiters.loginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        if (!passkeys.available() || !settings.passkeyLoginAllowed()) {
            throw ApiException.unavailable();
        }
        return passkeys.beginPasswordless(ClientAddress.forStorage(remoteAddress), now());
    }

    /**
     * @return a {@link LoginResponse} when done, otherwise a {@link MfaDtos.PendingResponse}
     */
    public Object pollPasswordless(String ceremonyId, String pollToken, String remoteAddress) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        String ip = ClientAddress.forStorage(remoteAddress);
        LocalDateTime now = now();
        String installId = binding.installIdForNewSession();
        PasskeyService.PasswordlessPoll poll = passkeys.pollPasswordless(ceremonyId, pollToken, now);
        return switch (poll.status()) {
            case PENDING -> new MfaDtos.PendingResponse(true, "PENDING");
            case FAILED -> throw ApiException.invalidCredentials();
            case DONE -> {
                UserRow user = users.findById(poll.userId()).orElse(null);
                if (!passkeys.passwordlessEligible(user, now)) {
                    throw ApiException.invalidCredentials();
                }
                yield issuer.issue(user, ip, secrets.usernameHash(user.username()), null, installId, now);
            }
        };
    }

    /**
     * Turns "sign in with a passkey instead of the password" on or off for the caller. Needs the password,
     * the server's permission, and at least one passkey. Passkeys that cannot be found without a username
     * (some security keys) will not work for it: the app says so.
     */
    public OkResponse setPasswordless(String authorization, MfaDtos.PasswordlessRequest body, String remoteAddress) {
        Account a = account(authorization, remoteAddress, true);
        if (body == null || body.enabled() == null) {
            throw ApiException.badRequest();
        }
        reauthenticate(a, body.currentAuthKey(), body.reauth(), remoteAddress);
        if (body.enabled() && (!passkeys.available() || !settings.passkeyLoginAllowed() || mfa.passkeyCount(a.userId()) == 0)) {
            throw ApiException.badRequest();
        }
        mfa.setPasskeyLogin(a.userId(), body.enabled());
        log.info("Passkey sign-in {} for {}", body.enabled() ? "enabled" : "disabled", a.user().username());
        return new OkResponse(true);
    }

    // ------------------------------------------------------------------ for administrators

    /**
     * Removes every second factor of an account (a person who lost their device and codes). The caller has
     * already been checked by the administration code.
     */
    public void resetFactors(String userId) {
        mfa.deleteAllFactors(userId);
        log.info("Second factors of account {} were reset", userId);
    }

    // ================================================================== helpers

    private record Account(String userId, UserRow user, AuthService.AuthenticatedSession session) {
    }

    /**
     * @param mutating true for changes: a switched session is refused and the password limiter applies
     */
    private Account account(String authorization, String remoteAddress, boolean mutating) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        AuthService.AuthenticatedSession session = auth.authenticateForSecuritySetup(authorization);
        if (mutating && session.isImpersonated()) {
            throw ApiException.forbidden();
        }
        UserRow user = users.findById(session.userId()).orElseThrow(ApiException::invalidSession);
        return new Account(user.id(), user, session);
    }

    private void reauthenticate(Account a, String currentAuthKey, net.englandtechnologies.vaultapi.auth.ReauthProof proof, String remoteAddress) {
        reauth.require(a.userId(), currentAuthKey, proof, remoteAddress);
    }

    /**
     * Generates recovery codes when the account has none left over from before; returns them (shown once),
     * or an empty list when the account already has codes.
     */
    private List<String> ensureRecoveryCodes(String userId) {
        return mfa.unusedRecoveryCodes(userId) > 0 ? List.of() : replaceRecoveryCodes(userId);
    }

    private List<String> replaceRecoveryCodes(String userId) {
        List<String> codes = RecoveryCodes.generate(random);
        List<byte[]> hashes = new ArrayList<>(codes.size());
        for (String code : codes) {
            hashes.add(secrets.recoveryCodeHash(userId, RecoveryCodes.normalize(code)));
        }
        mfa.replaceRecoveryCodes(userId, hashes, now());
        return codes;
    }

    private void dropRecoveryCodesIfNoFactor(String userId) {
        if (!mfa.hasSecondFactor(userId)) {
            mfa.deleteRecoveryCodes(userId);
        }
    }

    private static PasskeyInfo info(MfaRepository.PasskeyRow p) {
        return new PasskeyInfo(p.id(), p.name(), p.createdAt().toInstant(ZoneOffset.UTC).toEpochMilli(),
                p.lastUsedAt() == null ? null : p.lastUsedAt().toInstant(ZoneOffset.UTC).toEpochMilli());
    }

    private static Optional<byte[]> tokenHash(String token) {
        if (token == null || token.length() != 43) {
            return Optional.empty();
        }
        try {
            if (Base64.getUrlDecoder().decode(token).length != 32) {
                return Optional.empty();
            }
            return Optional.of(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (IllegalArgumentException | NoSuchAlgorithmException e) {
            return Optional.empty();
        }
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
