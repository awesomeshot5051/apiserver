package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.auth.AuthDtos.MfaRequiredResponse;
import net.englandtechnologies.vaultapi.config.VaultProperties;
import net.englandtechnologies.vaultapi.mfa.MfaRepository;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

/**
 * Decides, after the key was accepted, whether the person must prove a second factor, and if so hands out
 * the challenge. Kept apart from {@link AuthService} so the second-factor endpoints can create sessions
 * without a circular dependency.
 */
@Component
public class MfaLoginGate {

    /** How long the person has between the password and the second factor. */
    public static final Duration CHALLENGE_LIFETIME = Duration.ofMinutes(5);

    private final MfaRepository mfa;
    private final VaultProperties.WebAuthn webauthn;
    private final SecureRandom random;

    public MfaLoginGate(MfaRepository mfa, VaultProperties properties, SecureRandom random) {
        this.mfa = mfa;
        this.webauthn = properties.webauthn();
        this.random = random;
    }

    /**
     * @param installId the install key the first factor was bound to, kept so the second step has to use the same one
     * @return a challenge if the account has a second factor, otherwise empty (sign in with the password alone)
     */
    public Optional<MfaRequiredResponse> challengeFor(String userId, String ip, String installId, LocalDateTime now) {
        if (!mfa.hasSecondFactor(userId)) {
            return Optional.empty();
        }
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        mfa.insertChallenge(SessionIssuer.sha256(token), userId, ip, installId, now, now.plus(CHALLENGE_LIFETIME));
        return Optional.of(new MfaRequiredResponse(true, true, token, (int) CHALLENGE_LIFETIME.toSeconds(), methods(userId)));
    }

    /**
     * The ways this account can pass the second step right now. A passkey is offered only while the server
     * knows its own web address (otherwise the browser would refuse it).
     */
    public List<String> methods(String userId) {
        List<String> methods = new ArrayList<>(3);
        if (mfa.findTotp(userId).filter(MfaRepository.TotpRow::confirmed).isPresent()) {
            methods.add("totp");
        }
        if (webauthn.configured() && mfa.passkeyCount(userId) > 0) {
            methods.add("passkey");
        }
        if (mfa.unusedRecoveryCodes(userId) > 0) {
            methods.add("recovery");
        }
        return methods;
    }
}
