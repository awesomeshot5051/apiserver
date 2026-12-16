package net.englandtechnologies.vaultapi.sessionBinding;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.Optional;

/**
 * What the session binding found out about the request being handled, handed from {@link DpopFilter} to the services without
 * every controller method having to pass it along. Outside a web request (the command line, unit tests of a service) there is
 * no proof and no binding.
 */
@Component
public class RequestBinding {

    /**
     * A proof that passed every check of the filter: made by the holder of {@code thumbprint}, for this method and address, at
     * a fresh time, with a valid nonce, for this token (if there is one) and for this body.
     */
    public record VerifiedProof(String thumbprint, String jti, long iat) {
    }

    private static final String PROOF = RequestBinding.class.getName() + ".proof";
    private static final String SESSION_KEY = RequestBinding.class.getName() + ".sessionKey";
    private static final String REGISTERED = RequestBinding.class.getName() + ".registered";

    /** Called by the filter. */
    static void setProof(HttpServletRequest request, VerifiedProof proof) {
        request.setAttribute(PROOF, proof);
    }

    /** The verified proof of the current request, if it carried one. */
    public Optional<VerifiedProof> proof() {
        return Optional.ofNullable(attribute(PROOF, VerifiedProof.class));
    }

    /**
     * The thumbprint of the key the current request's session is bound to, once the session was resolved, or the empty
     * string (no session yet, or an unbound one). This is what goes into the install thumbprint field of a signed transcript
     * for a request made with a session.
     */
    public String sessionThumbprint() {
        String value = attribute(SESSION_KEY, String.class);
        return value == null ? "" : value;
    }

    /** Called after the session of the current request was resolved and its binding checked. */
    public void setSessionThumbprint(String thumbprint) {
        HttpServletRequest request = request();
        if (request != null) {
            request.setAttribute(SESSION_KEY, thumbprint == null ? "" : thumbprint);
        }
    }

    /**
     * @return true the first time it is called for the current request, so a proof is registered once even when a request
     * resolves its session more than once
     */
    public boolean firstRegistration() {
        HttpServletRequest request = request();
        if (request == null || request.getAttribute(REGISTERED) != null) {
            return false;
        }
        request.setAttribute(REGISTERED, Boolean.TRUE);
        return true;
    }

    /** The method and path of the current request, or empty outside a request. */
    public Optional<String[]> methodAndPath() {
        HttpServletRequest request = request();
        return request == null ? Optional.empty() : Optional.of(new String[]{request.getMethod(), request.getRequestURI()});
    }

    private <T> T attribute(String name, Class<T> type) {
        HttpServletRequest request = request();
        Object value = request == null ? null : request.getAttribute(name);
        return type.isInstance(value) ? type.cast(value) : null;
    }

    private static HttpServletRequest request() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        return attributes instanceof ServletRequestAttributes servlet ? servlet.getRequest() : null;
    }
}
