package net.englandtechnologies.vaultapi.accounts;

import net.englandtechnologies.vaultapi.access.PolicyEngine;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.ChangePasswordRequest;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.ChangePasswordResponse;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.CreateUserRequest;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.CreatedUser;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.CreatedUserResponse;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.KdfDefaultsResponse;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.OkResponse;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.RegisterRequest;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.RegisterResponse;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.RegistrationStatusResponse;
import net.englandtechnologies.vaultapi.auth.AuthService;
import net.englandtechnologies.vaultapi.auth.ExchangePurpose;
import net.englandtechnologies.vaultapi.auth.LoginChallengeService;
import net.englandtechnologies.vaultapi.auth.LoginTranscript;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos;
import net.englandtechnologies.vaultapi.config.LoginV2Settings;
import net.englandtechnologies.vaultapi.sessionBinding.RequestBinding;
import net.englandtechnologies.vaultapi.email.EmailAddress;
import net.englandtechnologies.vaultapi.email.EmailService;
import net.englandtechnologies.vaultapi.mfa.PasskeyService;
import net.englandtechnologies.vaultapi.admin.AdminRepository;
import net.englandtechnologies.vaultapi.admin.SystemSettingsRepository;
import net.englandtechnologies.vaultapi.auth.AttemptOutcome;
import net.englandtechnologies.vaultapi.auth.ClientAddress;
import net.englandtechnologies.vaultapi.auth.KdfParams;
import net.englandtechnologies.vaultapi.auth.KdfProfileCache;
import net.englandtechnologies.vaultapi.auth.LoginAttemptRepository;
import net.englandtechnologies.vaultapi.auth.AuthScheme;
import net.englandtechnologies.vaultapi.auth.Ed25519Verifier;
import net.englandtechnologies.vaultapi.auth.RateLimiters;
import net.englandtechnologies.vaultapi.auth.Reauthenticator;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.auth.ServerSecrets;
import net.englandtechnologies.vaultapi.auth.SessionRepository;
import net.englandtechnologies.vaultapi.auth.SlidingWindowLimiter;
import net.englandtechnologies.vaultapi.auth.UserRepository;
import net.englandtechnologies.vaultapi.auth.UserRow;
import net.englandtechnologies.vaultapi.auth.UsernameNormalizer;
import net.englandtechnologies.vaultapi.vault.VaultService;
import net.englandtechnologies.vaultapi.vault.VaultSlotRepository;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

/**
 * Account creation through the API.
 *
 * <p>Rules enforced here (and, for "exactly one SuperAdmin", also by the database):</p>
 * <ul>
 * <li>No request can create or promote a SuperAdmin. That account is created on the server with
 * the {@code create-superadmin} command, which works only while none exists.</li>
 * <li>Creating an account needs the {@code users.create} action (policy engine). Creating an
 * <em>admin</em> additionally needs the caller to be an admin or the SuperAdmin, even if a
 * policy ever grants {@code users.create} to ordinary accounts.</li>
 * <li>The password never reaches the server. The client sends its salt, the Argon2 parameters it
 * used, and the derived auth key. The parameters must equal the server's current defaults, so a
 * client cannot register an account with weak parameters.</li>
 * <li>Accounts created by someone else are flagged {@code must_change_password}, because the
 * creator knows the first password.</li>
 * </ul>
 */
@Service
public class AccountService {

    private static final Logger log = LoggerFactory.getLogger(AccountService.class);
    private static final int MAX_DISPLAY_NAME = 100;

    private final AccountRepository accounts;
    private final AuthService auth;
    private final PolicyEngine policies;
    private final KdfProfileCache kdfProfiles;
    private final ServerHasher hasher;
    private final RateLimiters limiters;
    private final UserRepository users;
    private final SessionRepository sessions;
    private final LoginAttemptRepository attempts;
    private final ServerSecrets secrets;
    private final TransactionTemplate tx;
    private final SystemSettingsRepository settings;
    private final AdminRepository adminRepository;
    private final Clock clock;
    private final EmailService emailService;
    private final PasskeyService passkeys;
    private final VaultService vault;
    private final Reauthenticator reauth;
    private final LoginChallengeService challenges;
    private final LoginV2Settings loginSettings;
    private final RequestBinding requestBinding;

    public AccountService(AccountRepository accounts, AuthService auth, PolicyEngine policies,
                          KdfProfileCache kdfProfiles, ServerHasher hasher, RateLimiters limiters,
                          UserRepository users, SessionRepository sessions, LoginAttemptRepository attempts,
                          ServerSecrets secrets, TransactionTemplate tx, SystemSettingsRepository settings,
                          AdminRepository adminRepository, Clock clock, EmailService emailService,
                          PasskeyService passkeys, VaultService vault, Reauthenticator reauth, LoginChallengeService challenges,
                          LoginV2Settings loginSettings, RequestBinding requestBinding) {
        this.challenges = challenges;
        this.loginSettings = loginSettings;
        this.requestBinding = requestBinding;
        this.accounts = accounts;
        this.auth = auth;
        this.policies = policies;
        this.kdfProfiles = kdfProfiles;
        this.hasher = hasher;
        this.limiters = limiters;
        this.users = users;
        this.sessions = sessions;
        this.attempts = attempts;
        this.secrets = secrets;
        this.tx = tx;
        this.settings = settings;
        this.adminRepository = adminRepository;
        this.clock = clock;
        this.emailService = emailService;
        this.passkeys = passkeys;
        this.reauth = reauth;
        this.vault = vault;
    }

    // ------------------------------------------------------------------ public information

    /**
     * The Argon2 parameters for new accounts. Public and not secret: prelogin shows the same
     * values for every account.
     */
    public KdfDefaultsResponse kdfDefaults(String remoteAddress) {
        throttle(limiters.kdfDefaultsPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        KdfParams d = kdfProfiles.defaults();
        return new KdfDefaultsResponse("argon2id", d.iterations(), d.memoryKib(), d.parallelism(), d.version());
    }

    // ------------------------------------------------------------------ create user

    public CreatedUserResponse createUser(String authorizationHeader, CreateUserRequest body, String remoteAddress) {
        refuseWhenTheOldLoginIsOff();
        throttle(limiters.createUserPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        String actorId = auth.authenticate(authorizationHeader);
        if (body == null) {
            throw ApiException.badRequest();
        }

        // Authorization first: who may do this at all.
        if (!policies.allowedActions(actorId).contains("users.create")) {
            throw ApiException.forbidden();
        }
        Role requested = parseCreatableRole(body.role());
        if (requested == Role.ADMIN && accounts.roleOf(actorId) == Role.USER) {
            // Only admins and the SuperAdmin may create admins.
            throw ApiException.forbidden();
        }

        ValidatedAccount account = validate(body.username(), body.displayName(), body.salt(), body.iterations(),
                body.memoryKiB(), body.parallelism(), body.version(), body.authKey());

        String status = parseStatus(body.status());
        String email = optionalEmail(body.email());
        String id = UUID.randomUUID().toString();
        String authHash = hasher.hash(body.authKey());
        String template = requested == Role.ADMIN ? "admin" : "user";
        accounts.createAccount(
                new AccountRepository.NewAccount(id, account.username(), account.displayName(), account.salt(),
                        account.kdf(), authHash, status, true, email),
                template, actorId, now());
        log.info("Account created: {} with role {} and status {} by user {}", account.username(), requested, status, actorId);
        return new CreatedUserResponse(true,
                new CreatedUser(id, account.username(), account.displayName(), requested.name()));
    }

    // ------------------------------------------------------------------ self-registration

    /** Names that look like staff or the system. Nobody can register them for themselves. */
    private static final java.util.Set<String> RESERVED_NAMES = java.util.Set.of("admin", "administrator", "root",
            "superadmin", "system", "support", "security", "owner", "etvaultguard", "englandtechnologies", "noreply");
    private static final int MAX_PENDING = 200;

    /**
     * Tells a client whether it should offer "Create account", and the password policy to enforce.
     * Public: it reveals nothing about accounts.
     */
    public RegistrationStatusResponse registrationStatus(String remoteAddress) {
        throttle(limiters.kdfDefaultsPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        return new RegistrationStatusResponse(true, settings.registrationMode(), settings.passwordPolicy(),
                passkeys.available() && settings.passkeyLoginAllowed());
    }

    /**
     * Creates an account for someone who is not signed in, when the SuperAdmin has allowed it.
     *
     * <ul>
     * <li>The account is always a standard user, never an admin.</li>
     * <li>In APPROVAL mode it is PENDING (cannot sign in) until an admin activates it, and every admin
     * gets a message. In OPEN mode it is ACTIVE at once.</li>
     * <li>Limited per address and in total per hour, and the number of waiting accounts is capped, so
     * the endpoint cannot be used to fill the database or burn CPU on password hashing.</li>
     * <li>As everywhere, the password never arrives: the request carries the salt, the Argon2
     * parameters (which must be the server's defaults) and the derived key.</li>
     * </ul>
     */
    public RegisterResponse register(RegisterRequest body, String remoteAddress) {
        refuseWhenTheOldLoginIsOff();
        String mode = settings.registrationMode();
        if ("DISABLED".equals(mode)) {
            throw ApiException.registrationClosed();
        }
        throttle(limiters.registerPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        throttle(limiters.registerGlobal.tryAcquire("global"));
        if (body == null) {
            throw ApiException.badRequest();
        }
        ValidatedAccount account = validate(body.username(), body.displayName(), body.salt(), body.iterations(),
                body.memoryKiB(), body.parallelism(), body.version(), body.authKey());
        // Required here, unlike when an admin creates an account: it is how the person is reached later.
        String email = EmailAddress.normalize(body.email()).orElseThrow(ApiException::badRequest);
        if (RESERVED_NAMES.contains(account.username())) {
            throw ApiException.usernameTaken();
        }
        boolean needsApproval = "APPROVAL".equals(mode);
        if (needsApproval && accounts.pendingCount() >= MAX_PENDING) {
            throw ApiException.registrationClosed();
        }

        String id = UUID.randomUUID().toString();
        String authHash = hasher.hash(body.authKey());
        String status = needsApproval ? "PENDING" : "ACTIVE";
        LocalDateTime now = now();
        accounts.createAccount(new AccountRepository.NewAccount(id, account.username(), account.displayName(),
                account.salt(), account.kdf(), authHash, status, false, email), "user", null, now);
        // The address is confirmed inside the program after the first sign-in, with this code.
        emailService.sendRegistrationCode(id, email);
        if (needsApproval) {
            notifyAdmins(account.username(), now);
        }
        log.info("Self-registered account {} ({}) from {}", account.username(), status,
                net.englandtechnologies.vaultapi.auth.ClientAddress.forStorage(remoteAddress));
        return new RegisterResponse(true, status);
    }

    private void notifyAdmins(String username, LocalDateTime now) {
        String text = username + " has registered and is waiting for approval.";
        for (var admin : adminRepository.admins()) {
            adminRepository.addMessage(admin.id(), null, text, now);
        }
    }

    // ------------------------------------------------------------------ the v2 registration

    /**
     * With the old login switched off an account that has an auth hash could never sign in (there is no old login, and upgrading needs
     * the old proof), so the old routes that create such accounts are retired with it. The v2 routes below replace them.
     */
    private void refuseWhenTheOldLoginIsOff() {
        if (!loginSettings.v1Login().enabled()) {
            throw ApiException.notFound();
        }
    }

    private void requireV2() {
        if (!loginSettings.active()) {
            throw ApiException.notFound();
        }
    }

    /**
     * Hands out a single-use challenge for registering (or, for an administrator, creating) an account with this name. The same answer
     * whether or not the name is taken, so it reveals nothing about accounts; the name is only checked when the account is created.
     */
    public LoginV2Dtos.RegisterBeginResponse beginRegistration(LoginV2Dtos.RegisterBeginRequest body, String remoteAddress) {
        requireV2();
        throttle(limiters.preloginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        throttle(limiters.challengeGlobal.tryAcquire("global"));
        String username = UsernameNormalizer.normalize(body == null ? null : body.username()).orElseThrow(ApiException::badRequest);
        byte[] challenge = challenges.issue(ExchangePurpose.REGISTER, username, null, now());
        return new LoginV2Dtos.RegisterBeginResponse(true, LoginTranscript.SCHEME_SIG, LoginTranscript.PROTOCOL_VERSION,
                loginSettings.serverId(), username, Base64.getUrlEncoder().withoutPadding().encodeToString(challenge),
                (int) loginSettings.loginV2().challengeLifetime().toSeconds());
    }

    /**
     * Creates an account that signs in with the v2 login from the start, for someone who is not signed in, when the SuperAdmin allows
     * self-registration. The rules are those of {@link #register}: always a standard user, PENDING or ACTIVE by the registration mode,
     * limited per address and in total, the email address required and verified inside the program afterwards. The account is stored
     * as V2 with no auth hash and no old login at all.
     *
     * <p>What is different is the proof. The key signs a transcript that holds this server's name, the username, the challenge from
     * {@link #beginRegistration}, the key itself, and the salt and cost it was derived with; the challenge is used up before the signature
     * is looked at. A challenge that was not handed out for this name and purpose, was used or expired, and a signature that does not
     * verify are the same {@code 401 invalid_credentials}.</p>
     */
    public RegisterResponse registerV2(LoginV2Dtos.RegisterRequest body, String remoteAddress) {
        requireV2();
        String mode = settings.registrationMode();
        if ("DISABLED".equals(mode)) {
            throw ApiException.registrationClosed();
        }
        throttle(limiters.registerPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        throttle(limiters.registerGlobal.tryAcquire("global"));
        if (body == null) {
            throw ApiException.badRequest();
        }
        V2Material material = validateV2(body.username(), body.displayName(), body.salt(), body.iterations(), body.memoryKiB(),
                body.parallelism(), body.version(), body.publicKey(), body.challenge(), body.signature());
        String email = EmailAddress.normalize(body.email()).orElseThrow(ApiException::badRequest);
        if (RESERVED_NAMES.contains(material.account().username())) {
            throw ApiException.usernameTaken();
        }
        boolean needsApproval = "APPROVAL".equals(mode);
        if (needsApproval && accounts.pendingCount() >= MAX_PENDING) {
            throw ApiException.registrationClosed();
        }
        requireProofOfPossession(material);

        String id = UUID.randomUUID().toString();
        String status = needsApproval ? "PENDING" : "ACTIVE";
        LocalDateTime now = now();
        accounts.createAccount(AccountRepository.NewAccount.v2(id, material.account().username(), material.account().displayName(),
                material.account().salt(), material.account().kdf(), material.publicKey(), status, false, email), "user", null, now);
        emailService.sendRegistrationCode(id, email);
        if (needsApproval) {
            notifyAdmins(material.account().username(), now);
        }
        log.info("Self-registered v2 account {} ({}) from {}", material.account().username(), status,
                ClientAddress.forStorage(remoteAddress));
        return new RegisterResponse(true, status);
    }

    /**
     * An administrator creates a user or an admin that signs in with the v2 login from the start. The same authorization as
     * {@link #createUser}, the same proof as {@link #registerV2}. The account must change its password at the first sign-in, because
     * the creator knows the first one.
     */
    public CreatedUserResponse createUserV2(String authorizationHeader, LoginV2Dtos.CreateUserRequest body, String remoteAddress) {
        requireV2();
        throttle(limiters.createUserPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        String actorId = auth.authenticate(authorizationHeader);
        if (body == null) {
            throw ApiException.badRequest();
        }
        if (!policies.allowedActions(actorId).contains("users.create")) {
            throw ApiException.forbidden();
        }
        Role requested = parseCreatableRole(body.role());
        if (requested == Role.ADMIN && accounts.roleOf(actorId) == Role.USER) {
            throw ApiException.forbidden();
        }
        V2Material material = validateV2(body.username(), body.displayName(), body.salt(), body.iterations(), body.memoryKiB(),
                body.parallelism(), body.version(), body.publicKey(), body.challenge(), body.signature());
        String status = parseStatus(body.status());
        String email = optionalEmail(body.email());
        requireProofOfPossession(material);

        String id = UUID.randomUUID().toString();
        accounts.createAccount(AccountRepository.NewAccount.v2(id, material.account().username(), material.account().displayName(),
                material.account().salt(), material.account().kdf(), material.publicKey(), status, true, email),
                requested == Role.ADMIN ? "admin" : "user", actorId, now());
        log.info("v2 account created: {} with role {} and status {} by user {}", material.account().username(), requested, status, actorId);
        return new CreatedUserResponse(true, new CreatedUser(id, material.account().username(), material.account().displayName(), requested.name()));
    }

    private record V2Material(ValidatedAccount account, byte[] publicKey, byte[] challenge, byte[] signature) {
    }

    /** Shape of everything, with no database access. A shape fault is a 400, as at the old registration. */
    private V2Material validateV2(String username, String displayName, String saltText, int iterations, int memoryKiB, int parallelism,
                                  int version, String publicKeyText, String challengeText, String signatureText) {
        ValidatedAccount account = validateAccountFields(username, displayName, saltText, iterations, memoryKiB, parallelism, version);
        byte[] publicKey = decodeFixed(publicKeyText, 32).orElseThrow(ApiException::badRequest);
        byte[] challenge = decodeFixed(challengeText, LoginTranscript.CHALLENGE_BYTES).orElseThrow(ApiException::badRequest);
        byte[] signature = decodeSignature(signatureText).orElseThrow(ApiException::badRequest);
        if (!Ed25519Verifier.isAcceptablePublicKey(publicKey)) {
            throw ApiException.badRequest();
        }
        return new V2Material(account, publicKey, challenge, signature);
    }

    /**
     * Uses the challenge up (so a failed attempt burns it), then checks that the key signed the transcript. Both failures are the same
     * uniform refusal, and nothing is counted: there is no account to count against.
     */
    private void requireProofOfPossession(V2Material material) {
        boolean challengeOk = challenges.consume(ExchangePurpose.REGISTER, material.challenge(), material.account().username(), now());
        String thumbprint = requestBinding.proof().map(RequestBinding.VerifiedProof::thumbprint).orElse("");
        byte[] transcript = new LoginTranscript(LoginTranscript.Purpose.REGISTER, LoginTranscript.PROTOCOL_VERSION,
                LoginTranscript.SCHEME_SIG, loginSettings.serverId(), material.account().username(), material.challenge(),
                material.publicKey(), thumbprint, material.account().salt(), material.account().kdf()).encode();
        boolean signatureOk = Ed25519Verifier.verify(material.publicKey(), transcript, material.signature());
        if (!challengeOk || !signatureOk) {
            throw ApiException.invalidCredentials();
        }
    }

    // ------------------------------------------------------------------ change password

    /**
     * Changes the signed-in user's own password. The client proves it knows the current password
     * by sending the auth key derived from it, and supplies a new salt and the new auth key.
     *
     * <p>A wrong current key counts as a failed login (the same lockout rules), so a stolen
     * session cannot be used to guess the password. On success the credentials are replaced, the
     * must-change flag is cleared, and every other session of the account is revoked.</p>
     *
     * <p>If the account has a vault, the request also carries the new PASSWORD key slot and the revision the
     * client read. The new credentials and the new slot are stored in one transaction: both or neither.</p>
     *
     * @throws ApiException forbidden without the {@code account.change_password} action,
     *                      invalid_credentials if the current key is wrong or the account is locked
     */
    public ChangePasswordResponse changePassword(String authorizationHeader, ChangePasswordRequest body, String remoteAddress) {
        throttle(limiters.loginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        AuthService.AuthenticatedSession session = auth.authenticateForSecuritySetup(authorizationHeader);
        if (session.isImpersonated()) {
            throw ApiException.forbidden(); // a switched session never changes the real user's credentials
        }
        if (body == null) {
            throw ApiException.badRequest();
        }
        if (!policies.allowedActions(session.userId()).contains("account.change_password")) {
            throw ApiException.forbidden();
        }

        byte[] newSalt = decodeFixed(body.salt(), 16).orElseThrow(ApiException::badRequest);
        KdfParams newParams = new KdfParams(body.version(), body.iterations(), body.memoryKiB(), body.parallelism());
        if (!newParams.equals(kdfProfiles.defaults())) {
            throw ApiException.badRequest();
        }
        UserRow user = users.findById(session.userId()).orElseThrow(ApiException::invalidSession);
        // An account on v2 proves the current password with a signature and registers a new public key. An account on v1 does
        // what it always did: two auth keys. Each kind of body is refused on the other kind of account.
        boolean v2 = user.authScheme() != AuthScheme.V1;
        byte[] newPublicKey = null;
        byte[] newKeySignature = null;
        String newKey = null;
        if (v2) {
            if (body.currentAuthKey() != null) {
                // An auth key is never accepted for an account on v2, whatever else is in the body: the uniform refusal.
                reauth.check(user.id(), body.currentAuthKey(), body.reauth(), remoteAddress);
            }
            if (body.newAuthKey() != null || body.newPublicKey() == null) {
                throw ApiException.badRequest();
            }
            newPublicKey = decodeFixed(body.newPublicKey(), 32).orElseThrow(ApiException::badRequest);
            newKeySignature = decodeSignature(body.newKeySignature()).orElseThrow(ApiException::badRequest);
            if (!Ed25519Verifier.isAcceptablePublicKey(newPublicKey)) {
                throw ApiException.badRequest();
            }
        } else {
            newKey = body.newAuthKey();
            if (decodeFixed(body.currentAuthKey(), 32).isEmpty() || decodeFixed(newKey, 32).isEmpty()
                    || body.newPublicKey() != null || body.newKeySignature() != null) {
                throw ApiException.badRequest();
            }
        }

        // Cheap shape check of the vault slot before any hashing. Whether one is needed is decided in the transaction.
        VaultSlotRepository.Slot vaultSlot = vault.parseOptional(body.vaultSlot());

        LocalDateTime now = now();
        String ip = ClientAddress.forStorage(remoteAddress);

        // The proof of the current password. A wrong one counts as a failed login, a locked account is refused, and the answer
        // for a v2 account is the challenge the proof used, which the new key must also have signed.
        byte[] challenge = reauth.check(user.id(), body.currentAuthKey(), body.reauth(), remoteAddress);
        if (v2 && !reauth.newKeyIsHeld(user, challenge, newPublicKey, newSalt, newParams, newKeySignature)) {
            throw ApiException.badRequest(); // the new key did not sign for this request: nothing is changed
        }

        String newHash = v2 ? null : hasher.hash(newKey);
        byte[] publicKeyToStore = newPublicKey;
        Integer revision = tx.execute(status -> {
            // The vault check comes first so a refused slot leaves the old credentials untouched (and so it is
            // under the account lock before anything is written).
            Integer newRevision = vault.applyPasswordChange(user.id(), body.expectedRevision(), vaultSlot, now);
            if (v2) {
                users.changeCredentialsV2(user.id(), newSalt, newParams, publicKeyToStore, now);
            } else {
                users.changeCredentials(user.id(), newSalt, newParams, newHash, now);
            }
            sessions.revokeAllExcept(user.id(), session.tokenHash(), now);
            return newRevision;
        });
        log.info("Password changed for {} from {}{}", user.username(), ip, revision == null ? "" : " (vault key slot replaced)");
        return new ChangePasswordResponse(true, revision);
    }

    // ------------------------------------------------------------------ helpers

    private static String optionalEmail(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        return EmailAddress.normalize(raw).orElseThrow(ApiException::badRequest);
    }

    private static String parseStatus(String status) {
        if (status == null) {
            return "ACTIVE";
        }
        return switch (status.toUpperCase(Locale.ROOT)) {
            case "ACTIVE" -> "ACTIVE";
            case "DISABLED" -> "DISABLED";
            default -> throw ApiException.badRequest();
        };
    }

    private static Role parseCreatableRole(String role) {
        if (role == null) {
            throw ApiException.badRequest();
        }
        return switch (role.toUpperCase(Locale.ROOT)) {
            case "USER" -> Role.USER;
            case "ADMIN" -> Role.ADMIN;
            default -> throw ApiException.badRequest(); // SUPERADMIN can never be requested
        };
    }

    private record ValidatedAccount(String username, String displayName, byte[] salt, KdfParams kdf) {
    }

    private ValidatedAccount validate(String rawUsername, String rawDisplayName, String saltText, int iterations,
                                      int memoryKiB, int parallelism, int version, String authKeyText) {
        ValidatedAccount account = validateAccountFields(rawUsername, rawDisplayName, saltText, iterations, memoryKiB, parallelism, version);
        byte[] authKey = decodeFixed(authKeyText, 32).orElseThrow(ApiException::badRequest);
        Arrays.fill(authKey, (byte) 0); // only the shape is checked here; the text is hashed later
        return account;
    }

    /** What both kinds of registration check: the name, the display name, the salt, and that the cost is the server's defaults. */
    private ValidatedAccount validateAccountFields(String rawUsername, String rawDisplayName, String saltText, int iterations,
                                                   int memoryKiB, int parallelism, int version) {
        String username = UsernameNormalizer.normalize(rawUsername).orElseThrow(ApiException::badRequest);

        String displayName = rawDisplayName == null ? "" : rawDisplayName.trim();
        if (displayName.isEmpty()) {
            displayName = username;
        }
        if (displayName.length() > MAX_DISPLAY_NAME || displayName.codePoints().anyMatch(Character::isISOControl)) {
            throw ApiException.badRequest();
        }

        KdfParams requested = new KdfParams(version, iterations, memoryKiB, parallelism);
        if (!requested.equals(kdfProfiles.defaults())) {
            throw ApiException.badRequest();
        }
        byte[] salt = decodeFixed(saltText, 16).orElseThrow(ApiException::badRequest);
        return new ValidatedAccount(username, displayName, salt, requested);
    }

    /** A base64url Ed25519 signature: 64 bytes, 86 characters (longer than the 64 character limit of the shorter values). */
    private static Optional<byte[]> decodeSignature(String text) {
        if (text == null || text.length() > 128) {
            return Optional.empty();
        }
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(text);
            return decoded.length == 64 ? Optional.of(decoded) : Optional.empty();
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static Optional<byte[]> decodeFixed(String text, int expectedBytes) {
        if (text == null || text.length() > 64) {
            return Optional.empty();
        }
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(text);
            return decoded.length == expectedBytes ? Optional.of(decoded) : Optional.empty();
        } catch (IllegalArgumentException e) {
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
