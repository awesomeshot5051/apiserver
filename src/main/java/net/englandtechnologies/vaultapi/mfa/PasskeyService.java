package net.englandtechnologies.vaultapi.mfa;

import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorAssertionResponse;
import com.yubico.webauthn.data.AuthenticatorAttestationResponse;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.ClientAssertionExtensionOutputs;
import com.yubico.webauthn.data.ClientRegistrationExtensionOutputs;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import net.englandtechnologies.vaultapi.admin.SystemSettingsRepository;
import net.englandtechnologies.vaultapi.auth.RateLimiters;
import net.englandtechnologies.vaultapi.auth.ServerSecrets;
import net.englandtechnologies.vaultapi.auth.UserRepository;
import net.englandtechnologies.vaultapi.auth.UserRow;
import net.englandtechnologies.vaultapi.config.VaultProperties;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Passkeys (WebAuthn) as a second factor.
 *
 * <p>A desktop Java program cannot call the platform's passkey store (Apple Passwords, Google Password
 * Manager, Windows Hello, a password manager's passkeys, a security key). A web browser can. So the app asks
 * this service for a <em>ceremony</em>, opens the address in the person's browser, and polls until the
 * browser has finished. The browser page is served by this API, which is also what binds the passkey to the
 * API's web address.</p>
 *
 * <p>Rules: a ceremony id is 256 random bits, stored only as a hash, lives five minutes and finishes at
 * most once. For a sign-in the browser only proves the passkey; the session token goes to the app, which
 * holds the matching MFA token. Verification of the browser's answer is done by the Yubico WebAuthn
 * library (challenge, origin, relying party id, signature, counter), not by code written here.</p>
 */
@Service
public class PasskeyService {

    private static final Logger log = LoggerFactory.getLogger(PasskeyService.class);
    public static final Duration CEREMONY_LIFETIME = Duration.ofMinutes(5);

    public enum LoginPoll { PENDING, DONE, FAILED }

    /** Characters of the approval code: no 0 or O, 1 or I or L, which look alike when read off a screen and typed. 31 of them. */
    static final String CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    static final int CODE_LENGTH = 8;
    /** Wrong codes one ceremony tolerates before it is ended. */
    static final int MAX_CODE_ATTEMPTS = 5;

    /**
     * What the approval page shows before anything is asked of the person.
     *
     * @param requestedAt when the request was made, epoch milliseconds
     * @param network     a coarse network the request came from (an IPv4 address with its last part hidden, an IPv6 /48), or null when
     *                    the client address is not a public one (no trusted proxy setting provides the real address)
     * @param username    the account, when it is already known (a second step after a password); null for a passkey sign-in alone,
     *                    where the passkey itself says which account it is
     * @param codeRequired whether the person must type the code shown in the app
     */
    public record ApprovalDetails(String purpose, long requestedAt, String network, String username, boolean codeRequired) {
    }

    /** The answer to the browser after a passkey was accepted. {@code confirm} means one more step: confirm the account named. */
    public record FinishResult(boolean confirm, String username) {
    }

    public record RegistrationPoll(String status, MfaRepository.PasskeyRow passkey) {
    }

    private final MfaRepository mfa;
    private final UserRepository users;
    private final ServerSecrets secrets;
    private final SecureRandom random;
    private final VaultProperties.WebAuthn config;
    private final java.time.Clock clock;
    private final SystemSettingsRepository settings;
    private final RateLimiters limiters;
    private final RelyingParty rp;

    public PasskeyService(MfaRepository mfa, UserRepository users, ServerSecrets secrets, SecureRandom random,
                          VaultProperties properties, java.time.Clock clock, SystemSettingsRepository settings,
                          RateLimiters limiters) {
        this.settings = settings;
        this.limiters = limiters;
        this.mfa = mfa;
        this.users = users;
        this.secrets = secrets;
        this.random = random;
        this.config = properties.webauthn();
        this.clock = clock;
        if (config.configured()) {
            this.rp = RelyingParty.builder()
                    .identity(RelyingPartyIdentity.builder().id(config.rpId()).name(config.rpName()).build())
                    .credentialRepository(new Credentials())
                    .origins(Set.of(config.origin()))
                    .build();
        } else {
            this.rp = null;
            log.info("Passkeys are off: vault.webauthn.rp-id and vault.webauthn.origin are not set.");
        }
    }

    public boolean available() {
        return rp != null;
    }

    // ------------------------------------------------------------------ starting a ceremony (called by the app)

    public MfaDtos.CeremonyResponse beginRegistration(UserRow user, String name, LocalDateTime now) {
        requireAvailable();
        PublicKeyCredentialCreationOptions options = rp.startRegistration(StartRegistrationOptions.builder()
                .user(UserIdentity.builder().name(user.username()).displayName(user.displayName())
                        .id(new ByteArray(secrets.userHandle(user.id()))).build())
                .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                        .residentKey(ResidentKeyRequirement.PREFERRED)
                        .userVerification(UserVerificationRequirement.PREFERRED).build())
                .build());
        String id = newId();
        try {
            mfa.insertCeremony(hash(id), "REGISTER", user.id(), null, options.toJson(), name, now, now.plus(CEREMONY_LIFETIME));
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException("Could not store the passkey request", e);
        }
        return new MfaDtos.CeremonyResponse(true, id, urlFor(id), (int) CEREMONY_LIFETIME.toSeconds());
    }

    public MfaDtos.CeremonyResponse beginLogin(UserRow user, byte[] challengeHash, String requestIp, LocalDateTime now) {
        requireAvailable();
        AssertionRequest request = rp.startAssertion(StartAssertionOptions.builder()
                .username(user.username()).userVerification(UserVerificationRequirement.PREFERRED).build());
        String id = newId();
        try {
            mfa.insertCeremony(hash(id), "LOGIN", user.id(), challengeHash, request.toJson(), null, now, now.plus(CEREMONY_LIFETIME));
            mfa.setCeremonyRequestIp(hash(id), requestIp);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException("Could not store the passkey request", e);
        }
        return new MfaDtos.CeremonyResponse(true, id, urlFor(id), (int) CEREMONY_LIFETIME.toSeconds());
    }

    /**
     * Starts a sign-in with a passkey alone. The account is not known yet: the browser lists the person's
     * passkeys for this site and the one they pick says who they are, so nobody can use this to find out which
     * usernames exist. The app keeps the returned poll token to itself; the browser never gets it.
     *
     * @return the ceremony and the poll token
     */
    public MfaDtos.PasswordlessStartResponse beginPasswordless(String requestIp, LocalDateTime now) {
        requireAvailable();
        // User verification is required: the passkey is the only thing standing in for the password.
        AssertionRequest request = rp.startAssertion(StartAssertionOptions.builder()
                .userVerification(UserVerificationRequirement.REQUIRED).build());
        String id = newId();
        String pollToken = newId();
        String userCode = newUserCode();
        try {
            mfa.insertPasswordlessCeremony(hash(id), hash(pollToken), secrets.passkeyCodeHash(userCode), requestIp, request.toJson(), now,
                    now.plus(CEREMONY_LIFETIME));
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException("Could not store the passkey request", e);
        }
        return new MfaDtos.PasswordlessStartResponse(true, id, urlFor(id), pollToken, (int) CEREMONY_LIFETIME.toSeconds(), userCode);
    }

    /** Eight characters from {@link #CODE_ALPHABET}, each chosen uniformly. */
    private String newUserCode() {
        StringBuilder code = new StringBuilder(CODE_LENGTH);
        for (int i = 0; i < CODE_LENGTH; i++) {
            code.append(CODE_ALPHABET.charAt(random.nextInt(CODE_ALPHABET.length())));
        }
        return code.toString();
    }

    /**
     * Can this account sign in with a passkey alone right now?
     */
    public boolean passwordlessEligible(UserRow user, LocalDateTime now) {
        return user != null && user.isActive() && !user.isLocked(now) && user.passkeyLogin() && settings.passkeyLoginAllowed()
                && mfa.passkeyCount(user.id()) > 0;
    }

    public record PasswordlessPoll(LoginPoll status, String userId) {
    }

    /**
     * @throws ApiException invalid_credentials for an unknown, expired or foreign ceremony
     */
    public PasswordlessPoll pollPasswordless(String ceremonyId, String pollToken, LocalDateTime now) {
        byte[] idHash = hashOrNull(ceremonyId);
        byte[] tokenHash = hashOrNull(pollToken);
        MfaRepository.Ceremony c = idHash == null || tokenHash == null ? null : mfa.findCeremony(idHash, now).orElse(null);
        if (c == null || !"PASSKEY_LOGIN".equals(c.purpose()) || c.challengeHash() == null
                || !MessageDigest.isEqual(c.challengeHash(), tokenHash)) {
            throw ApiException.invalidCredentials();
        }
        return switch (c.status()) {
            case "DONE" -> {
                mfa.deleteCeremony(idHash);
                yield new PasswordlessPoll(LoginPoll.DONE, c.userId());
            }
            case "FAILED" -> {
                mfa.deleteCeremony(idHash);
                yield new PasswordlessPoll(LoginPoll.FAILED, null);
            }
            default -> new PasswordlessPoll(LoginPoll.PENDING, null);
        };
    }

    // ------------------------------------------------------------------ polling (called by the app)

    public LoginPoll pollLogin(String ceremonyId, byte[] challengeHash, LocalDateTime now) {
        byte[] idHash = hashOrNull(ceremonyId);
        MfaRepository.Ceremony c = idHash == null ? null : mfa.findCeremony(idHash, now).orElse(null);
        if (c == null || !"LOGIN".equals(c.purpose()) || c.challengeHash() == null
                || !MessageDigest.isEqual(c.challengeHash(), challengeHash)) {
            throw ApiException.invalidCredentials();
        }
        return switch (c.status()) {
            case "DONE" -> {
                mfa.deleteCeremony(idHash);
                yield LoginPoll.DONE;
            }
            case "FAILED" -> {
                mfa.deleteCeremony(idHash);
                yield LoginPoll.FAILED;
            }
            default -> LoginPoll.PENDING;
        };
    }

    public RegistrationPoll pollRegistration(String ceremonyId, String userId, LocalDateTime now) {
        byte[] idHash = hashOrNull(ceremonyId);
        MfaRepository.Ceremony c = idHash == null ? null : mfa.findCeremony(idHash, now).orElse(null);
        if (c == null || !"REGISTER".equals(c.purpose()) || !c.userId().equals(userId)) {
            throw ApiException.badRequest();
        }
        return switch (c.status()) {
            case "DONE" -> {
                mfa.deleteCeremony(idHash);
                MfaRepository.PasskeyRow row = mfa.passkeys(userId).stream()
                        .filter(p -> p.id().equals(c.passkeyId())).findFirst().orElseThrow(ApiException::badRequest);
                yield new RegistrationPoll("DONE", row);
            }
            case "FAILED" -> {
                mfa.deleteCeremony(idHash);
                yield new RegistrationPoll("FAILED", null);
            }
            default -> new RegistrationPoll("PENDING", null);
        };
    }

    // ------------------------------------------------------------------ the browser's side

    /**
     * What the approval page shows before it asks for anything: what was requested, when, from which network, and (when it is
     * already known) for which account. Nothing here is secret beyond the ceremony id, which is the only way to ask.
     */
    public ApprovalDetails details(String ceremonyId, LocalDateTime now) {
        requireAvailable();
        MfaRepository.Ceremony c = waiting(ceremonyId, now);
        String username = c.userId() == null ? null : users.findById(c.userId()).map(UserRow::username).orElse(null);
        return new ApprovalDetails(c.purpose(), c.createdAt().atZone(clock.getZone()).toInstant().toEpochMilli(), region(c.requestIp()),
                username, "PASSKEY_LOGIN".equals(c.purpose()));
    }

    /**
     * Checks the code the person typed at the approval step. A wrong code, a ceremony that does not exist or is over, one that has no
     * code, and one whose code was already accepted all give the same {@code bad_request}, so nothing is revealed by trying. A wrong
     * code counts against the ceremony (five and it is ended) and against the client address.
     *
     * @param limiterKey the client address key, for the per-address limit
     * @throws ApiException rate_limited when the address has failed too often, otherwise bad_request for any failure
     */
    public void verifyCode(String ceremonyId, String code, String limiterKey, LocalDateTime now) {
        requireAvailable();
        if (limiters.passkeyCodeFailuresPerIp.isBlocked(limiterKey)) {
            throw ApiException.rateLimited(limiters.passkeyCodeFailuresPerIp.retryAfterSeconds(limiterKey));
        }
        byte[] idHash = hashOrNull(ceremonyId);
        MfaRepository.Ceremony c = idHash == null ? null : mfa.findCeremony(idHash, now).orElse(null);
        if (c == null || !"PASSKEY_LOGIN".equals(c.purpose()) || !"PENDING".equals(c.status()) || c.userCodeHash() == null
                || c.codeVerified()) {
            limiters.passkeyCodeFailuresPerIp.record(limiterKey);
            throw ApiException.badRequest();
        }
        int attempts = mfa.claimCodeAttempt(idHash, MAX_CODE_ATTEMPTS);
        if (attempts < 0) {
            mfa.failCeremony(idHash);
            limiters.passkeyCodeFailuresPerIp.record(limiterKey);
            throw ApiException.badRequest();
        }
        String normalized = normalizeCode(code);
        boolean match = normalized != null && MessageDigest.isEqual(secrets.passkeyCodeHash(normalized), c.userCodeHash());
        if (!match || !mfa.markCodeVerified(idHash)) {
            if (attempts >= MAX_CODE_ATTEMPTS) {
                mfa.failCeremony(idHash); // the last try was wrong: the ceremony is over, and the app is told when it polls
            }
            limiters.passkeyCodeFailuresPerIp.record(limiterKey);
            throw ApiException.badRequest();
        }
    }

    /** Upper case, spaces and hyphens removed, and only the alphabet and the right length; otherwise null. */
    static String normalizeCode(String code) {
        if (code == null || code.length() > 32) {
            return null;
        }
        String normalized = code.toUpperCase(java.util.Locale.ROOT).replace(" ", "").replace("-", "");
        if (normalized.length() != CODE_LENGTH) {
            return null;
        }
        for (int i = 0; i < normalized.length(); i++) {
            if (CODE_ALPHABET.indexOf(normalized.charAt(i)) < 0) {
                return null;
            }
        }
        return normalized;
    }

    /**
     * A coarse description of where a request came from, or null if the address says nothing about the person: a loopback, private,
     * link-local or shared-address-space address is the proxy's own, not a client's. IPv4 keeps three parts, IPv6 keeps 48 bits.
     */
    static String region(String address) {
        if (address == null || address.isBlank() || address.length() > 45 || !address.matches("[0-9a-fA-F:.]+")) {
            return null;
        }
        try {
            java.net.InetAddress ip = java.net.InetAddress.getByName(address); // a literal: no name lookup happens
            byte[] b = ip.getAddress();
            if (ip.isLoopbackAddress() || ip.isSiteLocalAddress() || ip.isLinkLocalAddress() || ip.isAnyLocalAddress()
                    || ip.isMulticastAddress()) {
                return null;
            }
            if (b.length == 4) {
                int first = b[0] & 0xff;
                int second = b[1] & 0xff;
                if (first == 100 && second >= 64 && second <= 127) {
                    return null; // shared address space (carrier-grade NAT)
                }
                return first + "." + second + "." + (b[2] & 0xff) + ".x";
            }
            if ((b[0] & 0xfe) == 0xfc) {
                return null; // unique local addresses
            }
            return String.format("%02x%02x:%02x%02x:%02x%02x::/48", b[0], b[1], b[2], b[3], b[4], b[5]);
        } catch (java.net.UnknownHostException e) {
            return null;
        }
    }

    /**
     * What the web page needs to call the browser's passkey API: the purpose and the library's options. A passkey sign-in alone gives
     * them out only after the approval code was typed.
     */
    public String optionsFor(String ceremonyId, LocalDateTime now) {
        requireAvailable();
        MfaRepository.Ceremony c = waiting(ceremonyId, now);
        if ("PASSKEY_LOGIN".equals(c.purpose()) && !c.codeVerified()) {
            throw ApiException.badRequest();
        }
        try {
            if ("REGISTER".equals(c.purpose())) {
                return "{\"purpose\":\"REGISTER\",\"options\":"
                        + PublicKeyCredentialCreationOptions.fromJson(c.requestJson()).toCredentialsCreateJson() + "}";
            }
            return "{\"purpose\":\"LOGIN\",\"options\":" + AssertionRequest.fromJson(c.requestJson()).toCredentialsGetJson() + "}";
        } catch (java.io.IOException e) {
            throw new IllegalStateException("Stored passkey request is unreadable", e);
        }
    }

    /**
     * Verifies what the browser got from the authenticator. For a registration or a second step the ceremony ends here. For a
     * passkey sign-in alone it waits for the approver to confirm the account (the answer says so).
     *
     * @throws ApiException bad_request if the answer is not acceptable (the ceremony is then over), or if the approval code was not typed
     */
    public FinishResult finish(String ceremonyId, String credentialJson, LocalDateTime now) {
        requireAvailable();
        MfaRepository.Ceremony c = waiting(ceremonyId, now);
        byte[] idHash = hash(ceremonyId);
        try {
            if ("REGISTER".equals(c.purpose())) {
                finishRegistration(idHash, c, credentialJson, now);
                return new FinishResult(false, null);
            } else if ("PASSKEY_LOGIN".equals(c.purpose())) {
                if (!c.codeVerified()) {
                    throw ApiException.badRequest();
                }
                return new FinishResult(true, finishPasswordless(idHash, c, credentialJson, now));
            } else {
                finishLogin(idHash, c, credentialJson, now);
                return new FinishResult(false, null);
            }
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            // Whatever went wrong (a bad signature, a wrong origin, a malformed answer) the ceremony is over.
            mfa.finishCeremony(idHash, "FAILED", null);
            log.warn("A passkey {} was rejected: {}: {}", c.purpose().toLowerCase(), e.getClass().getSimpleName(), e.getMessage());
            throw ApiException.badRequest();
        }
    }

    /**
     * The approver confirms the account a passkey sign-in alone would give a session to. Only from the confirm step, only once.
     */
    public void confirm(String ceremonyId, LocalDateTime now) {
        requireAvailable();
        byte[] idHash = hashOrNull(ceremonyId);
        MfaRepository.Ceremony c = idHash == null ? null : mfa.findCeremony(idHash, now).orElse(null);
        if (c == null || !"PASSKEY_LOGIN".equals(c.purpose()) || !"CONFIRM".equals(c.status()) || !c.codeVerified()
                || !mfa.completeConfirmedCeremony(idHash, "DONE")) {
            throw ApiException.badRequest();
        }
    }

    private void finishRegistration(byte[] idHash, MfaRepository.Ceremony c, String credentialJson, LocalDateTime now)
            throws Exception {
        PublicKeyCredentialCreationOptions options = PublicKeyCredentialCreationOptions.fromJson(c.requestJson());
        PublicKeyCredential<AuthenticatorAttestationResponse, ClientRegistrationExtensionOutputs> credential =
                PublicKeyCredential.parseRegistrationResponseJson(credentialJson);
        RegistrationResult result = rp.finishRegistration(FinishRegistrationOptions.builder()
                .request(options).response(credential).build());
        String passkeyId = UUID.randomUUID().toString();
        mfa.insertPasskey(new MfaRepository.PasskeyRow(passkeyId, c.userId(), result.getKeyId().getId().getBytes(),
                options.getUser().getId().getBytes(), result.getPublicKeyCose().getBytes(),
                credential.getResponse().getParsedAuthenticatorData().getSignatureCounter(),
                c.passkeyName() == null ? "Passkey" : c.passkeyName(), now, null));
        mfa.finishCeremony(idHash, "DONE", passkeyId);
    }

    private void finishLogin(byte[] idHash, MfaRepository.Ceremony c, String credentialJson, LocalDateTime now)
            throws Exception {
        AssertionRequest request = AssertionRequest.fromJson(c.requestJson());
        PublicKeyCredential<AuthenticatorAssertionResponse, ClientAssertionExtensionOutputs> credential =
                PublicKeyCredential.parseAssertionResponseJson(credentialJson);
        AssertionResult result = rp.finishAssertion(FinishAssertionOptions.builder()
                .request(request).response(credential).build());
        UserRow user = users.findById(c.userId()).orElse(null);
        if (!result.isSuccess() || user == null || !user.username().equals(result.getUsername())) {
            mfa.finishCeremony(idHash, "FAILED", null);
            throw ApiException.badRequest();
        }
        mfa.touchPasskey(result.getCredential().getCredentialId().getBytes(), result.getSignatureCount(), now);
        mfa.finishCeremony(idHash, "DONE", null);
    }

    private String finishPasswordless(byte[] idHash, MfaRepository.Ceremony c, String credentialJson, LocalDateTime now)
            throws Exception {
        AssertionRequest request = AssertionRequest.fromJson(c.requestJson());
        PublicKeyCredential<AuthenticatorAssertionResponse, ClientAssertionExtensionOutputs> credential =
                PublicKeyCredential.parseAssertionResponseJson(credentialJson);
        AssertionResult result = rp.finishAssertion(FinishAssertionOptions.builder()
                .request(request).response(credential).build());
        UserRow user = result.isSuccess() ? users.findByUsername(result.getUsername()).orElse(null) : null;
        if (!passwordlessEligible(user, now)) {
            log.warn("A passwordless passkey sign-in was refused: assertion ok={}, account found={}, "
                    + "passkey login on for the account={}, allowed system-wide={}", result.isSuccess(), user != null,
                    user != null && user.passkeyLogin(), settings.passkeyLoginAllowed());
            mfa.finishPasswordlessCeremony(idHash, "FAILED", null);
            throw ApiException.badRequest();
        }
        mfa.touchPasskey(result.getCredential().getCredentialId().getBytes(), result.getSignatureCount(), now);
        // The passkey is accepted, but the app only gets the session once the approver has seen the account and confirmed.
        mfa.finishPasswordlessCeremony(idHash, "CONFIRM", user.id());
        return user.username();
    }

    private MfaRepository.Ceremony waiting(String ceremonyId, LocalDateTime now) {
        byte[] idHash = hashOrNull(ceremonyId);
        MfaRepository.Ceremony c = idHash == null ? null : mfa.findCeremony(idHash, now).orElse(null);
        if (c == null || !"PENDING".equals(c.status())) {
            throw ApiException.badRequest();
        }
        return c;
    }

    // ------------------------------------------------------------------ the library's view of the database

    private final class Credentials implements CredentialRepository {

        @Override
        public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
            Set<PublicKeyCredentialDescriptor> ids = new HashSet<>();
            users.findByUsername(username).ifPresent(u -> mfa.passkeys(u.id()).forEach(p ->
                    ids.add(PublicKeyCredentialDescriptor.builder().id(new ByteArray(p.credentialId())).build())));
            return ids;
        }

        @Override
        public Optional<ByteArray> getUserHandleForUsername(String username) {
            return users.findByUsername(username).map(u -> new ByteArray(secrets.userHandle(u.id())));
        }

        @Override
        public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
            return mfa.findPasskeyByHandle(userHandle.getBytes()).flatMap(p -> users.findById(p.userId()))
                    .map(UserRow::username);
        }

        @Override
        public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
            return mfa.findPasskeyByCredential(credentialId.getBytes())
                    .filter(p -> Arrays.equals(p.userHandle(), userHandle.getBytes()))
                    .map(Credentials::registered);
        }

        @Override
        public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
            Set<RegisteredCredential> all = new HashSet<>();
            mfa.findPasskeyByCredential(credentialId.getBytes()).ifPresent(p -> all.add(registered(p)));
            return all;
        }

        private static RegisteredCredential registered(MfaRepository.PasskeyRow p) {
            return RegisteredCredential.builder().credentialId(new ByteArray(p.credentialId()))
                    .userHandle(new ByteArray(p.userHandle())).publicKeyCose(new ByteArray(p.publicKey()))
                    .signatureCount(p.signCount()).build();
        }
    }

    // ------------------------------------------------------------------ small helpers

    private void requireAvailable() {
        if (rp == null) {
            throw ApiException.unavailable();
        }
    }

    private String newId() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String urlFor(String id) {
        String origin = config.origin().endsWith("/") ? config.origin().substring(0, config.origin().length() - 1) : config.origin();
        return origin + "/v1/web/passkey/" + id;
    }

    private static byte[] hashOrNull(String id) {
        if (id == null || id.length() != 43) {
            return null;
        }
        try {
            if (Base64.getUrlDecoder().decode(id).length != 32) {
                return null;
            }
        } catch (IllegalArgumentException e) {
            return null;
        }
        return hash(id);
    }

    private static byte[] hash(String id) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(id.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
