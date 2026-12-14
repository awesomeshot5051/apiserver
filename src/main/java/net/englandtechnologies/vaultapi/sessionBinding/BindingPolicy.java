package net.englandtechnologies.vaultapi.sessionBinding;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.accounts.Role;
import net.englandtechnologies.vaultapi.config.LoginV2Settings;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.springframework.stereotype.Component;

import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;

/**
 * Every decision about binding a session to an install key, in one place (docs/LOGIN_V2_PLAN.md section 6.4).
 *
 * <ul>
 * <li><b>New session</b> ({@link #installIdForNewSession}): bound to the key of the verified proof on the request, or unbound if
 * there is none. With {@code allow-unbound=false} an unbound sign-in is refused with {@code 403 binding_required}.</li>
 * <li><b>Second step</b> ({@link #installIdForSecondStep}): a sign-in that was bound at the first step must present the same key at
 * the second; otherwise it is refused like a wrong second factor, without counting a try. A first step that was not bound is
 * bound by whatever proof the second step carries.</li>
 * <li><b>Every later request</b> ({@link #check}): a bound session needs the {@code DPoP} scheme and a proof made with its own key,
 * never seen before; an unbound session must use {@code Bearer}. Then, if the session is unbound, the sensitive actions and the
 * administrator role are refused with {@code 403 binding_required} unless {@code allow-unbound-sensitive} is true.</li>
 * </ul>
 */
@Component
public class BindingPolicy {

    private final LoginV2Settings settings;
    private final RequestBinding request;
    private final ProofReplayCache replay;
    private final AccountRepository accounts;

    public BindingPolicy(LoginV2Settings settings, RequestBinding request, ProofReplayCache replay, AccountRepository accounts) {
        this.settings = settings;
        this.request = request;
        this.replay = replay;
        this.accounts = accounts;
    }

    /**
     * @return the thumbprint to store with a new session, or null for an unbound one
     * @throws ApiException binding_required if an unbound session is not allowed
     */
    public String installIdForNewSession() {
        String thumbprint = request.proof().map(RequestBinding.VerifiedProof::thumbprint).orElse(null);
        if (thumbprint == null && !settings.sessionBinding().allowUnbound()) {
            throw ApiException.bindingRequired();
        }
        return thumbprint;
    }

    /**
     * @param storedAtFirstStep the thumbprint saved with the challenge when the first factor was accepted, or null
     */
    public String installIdForSecondStep(String storedAtFirstStep) {
        if (storedAtFirstStep == null) {
            return installIdForNewSession();
        }
        String presented = request.proof().map(RequestBinding.VerifiedProof::thumbprint).orElse(null);
        if (presented == null || !MessageDigest.isEqual(presented.getBytes(StandardCharsets.US_ASCII),
                storedAtFirstStep.getBytes(StandardCharsets.US_ASCII))) {
            throw ApiException.invalidCredentials();
        }
        return presented;
    }

    /**
     * Checks one request against the session it names.
     *
     * @param presentedScheme "Bearer" or "DPoP", the scheme the request used for its token
     * @param installId       the thumbprint the session is bound to, or null
     * @param userId          the account the session belongs to
     */
    public void check(String presentedScheme, String installId, String userId) {
        if (installId != null) {
            RequestBinding.VerifiedProof proof = request.proof().orElse(null);
            boolean ok = presentedScheme.equals("DPoP") && proof != null
                    && MessageDigest.isEqual(proof.thumbprint().getBytes(StandardCharsets.US_ASCII),
                    installId.getBytes(StandardCharsets.US_ASCII));
            if (!ok) {
                throw ApiException.invalidSession();
            }
            if (request.firstRegistration()) {
                ProofReplayCache.Result result = replay.register(proof.thumbprint(), proof.jti(), proof.iat());
                if (result == ProofReplayCache.Result.REPLAY) {
                    throw ApiException.invalidDpopProof();
                }
                if (result == ProofReplayCache.Result.FULL) {
                    throw ApiException.rateLimited(5);
                }
            }
            request.setSessionThumbprint(installId);
            return;
        }
        if (presentedScheme.equals("DPoP")) {
            throw ApiException.invalidSession(); // a token that was never bound is not used with a proof
        }
        request.setSessionThumbprint(null);
        if (!settings.sessionBinding().allowUnbound()) {
            throw ApiException.bindingRequired();
        }
        if (!settings.sessionBinding().allowUnboundSensitive() && isSensitiveRequest(userId)) {
            throw ApiException.bindingRequired();
        }
    }

    private boolean isSensitiveRequest(String userId) {
        String[] methodAndPath = request.methodAndPath().orElse(null);
        if (methodAndPath != null && SensitiveEndpoints.isSensitive(methodAndPath[0], methodAndPath[1])) {
            return true;
        }
        Role role = accounts.roleOf(userId);
        return role == Role.ADMIN || role == Role.SUPERADMIN;
    }
}
