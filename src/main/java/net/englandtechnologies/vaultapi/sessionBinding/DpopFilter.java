package net.englandtechnologies.vaultapi.sessionBinding;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import net.englandtechnologies.vaultapi.config.LoginV2Settings;
import net.englandtechnologies.vaultapi.sessionBinding.DpopProofParser.DpopException;
import net.englandtechnologies.vaultapi.sessionBinding.DpopProofParser.Proof;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Checks the DPoP proof of a request (RFC 9449, with the body digest extension of docs/LOGIN_V2_PLAN.md section 6.2) before any
 * controller runs.
 *
 * <p>It does nothing unless a public origin is configured. Then it puts a fresh nonce in {@code DPoP-Nonce} on every response and,
 * for a request that carries a proof or uses the {@code DPoP} authorization scheme, requires all of this:</p>
 * <ol>
 * <li>exactly one {@code DPoP} header, accepted by {@link DpopProofParser};</li>
 * <li>{@code htm} equal to the request method and {@code htu} equal to the configured public origin plus the request path
 * (never the {@code Host} header, never the query);</li>
 * <li>{@code iat} within one minute of now, either way;</li>
 * <li>a {@code nonce} this server issued in the last five minutes, otherwise {@code 401 use_dpop_nonce};</li>
 * <li>with {@code Authorization: DPoP <token>}: {@code ath} equal to the SHA-256 of the token. Without a token: no {@code ath}.
 * Any other authorization scheme next to a proof is refused;</li>
 * <li>a body (at most 16 KiB, read here): exactly one {@code Content-Digest: sha-256=:...:} equal to the body's SHA-256, and a
 * {@code cdg} claim equal to the same digest. No body: neither.</li>
 * </ol>
 * <p>Every failure is {@code 401 invalid_dpop_proof} (or {@code use_dpop_nonce}) with no detail. Whether the key belongs to the
 * session, and whether the proof was used before, is decided later, once the session is known. Nothing here logs a proof, a
 * token, a nonce or a digest.</p>
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 2)
public class DpopFilter extends OncePerRequestFilter {

    static final String PROOF_HEADER = "DPoP";
    static final String NONCE_HEADER = "DPoP-Nonce";
    static final String DIGEST_HEADER = "Content-Digest";
    static final long MAX_BODY_BYTES = 16 * 1024;
    /** How far from now a proof's iat may be, either way, in seconds. */
    static final long IAT_WINDOW_SECONDS = 60;
    private static final Pattern DIGEST_FORMAT = Pattern.compile("^sha-256=:([A-Za-z0-9+/]{43}=):$");

    private final LoginV2Settings settings;
    private final NonceService nonces;
    private final Clock clock;

    public DpopFilter(LoginV2Settings settings, NonceService nonces, Clock clock) {
        this.settings = settings;
        this.nonces = nonces;
        this.clock = clock;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!settings.bindingActive()) {
            chain.doFilter(request, response);
            return;
        }
        response.setHeader(NONCE_HEADER, nonces.issue());

        String authorization = request.getHeader("Authorization");
        boolean dpopScheme = authorization != null && authorization.regionMatches(true, 0, "DPoP ", 0, 5);
        List<String> proofs = Collections.list(request.getHeaders(PROOF_HEADER));
        if (proofs.isEmpty() && !dpopScheme) {
            chain.doFilter(request, response);
            return;
        }
        if (proofs.size() != 1) {
            reject(response, 401, "invalid_dpop_proof");
            return;
        }

        Proof proof;
        try {
            proof = DpopProofParser.parse(proofs.getFirst());
        } catch (DpopException e) {
            reject(response, 401, "invalid_dpop_proof");
            return;
        }
        if (!proof.htm().equals(request.getMethod()) || !proof.htu().equals(settings.publicOrigin() + request.getRequestURI())) {
            reject(response, 401, "invalid_dpop_proof");
            return;
        }
        long now = clock.instant().getEpochSecond();
        if (Math.abs(now - proof.iat()) > IAT_WINDOW_SECONDS) {
            reject(response, 401, "invalid_dpop_proof");
            return;
        }
        if (proof.nonce() == null || !nonces.isValid(proof.nonce())) {
            reject(response, 401, "use_dpop_nonce");
            return;
        }
        if (!tokenMatches(authorization, dpopScheme, proof)) {
            reject(response, 401, "invalid_dpop_proof");
            return;
        }

        byte[] body = request.getInputStream().readNBytes((int) MAX_BODY_BYTES + 1);
        if (body.length > MAX_BODY_BYTES) {
            reject(response, 413, "payload_too_large");
            return;
        }
        if (!bodyMatches(request, body, proof)) {
            reject(response, 401, "invalid_dpop_proof");
            return;
        }

        RequestBinding.setProof(request, new RequestBinding.VerifiedProof(proof.thumbprint(), proof.jti(), proof.iat()));
        chain.doFilter(body.length == 0 ? request : new CachedBodyRequest(request, body), response);
    }

    /** With the DPoP scheme the proof must name the token; without any token it must not name one; other schemes are refused. */
    private static boolean tokenMatches(String authorization, boolean dpopScheme, Proof proof) {
        if (dpopScheme) {
            String token = authorization.substring(5).trim();
            if (proof.ath() == null || token.isEmpty()) {
                return false;
            }
            String expected = DpopProofParser.digest(token.getBytes(StandardCharsets.US_ASCII));
            return MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII), proof.ath().getBytes(StandardCharsets.US_ASCII));
        }
        return authorization == null && proof.ath() == null;
    }

    /** The header and the claim must both be the digest of the bytes actually received; no bytes, no digest. */
    private static boolean bodyMatches(HttpServletRequest request, byte[] body, Proof proof) {
        List<String> headers = Collections.list(request.getHeaders(DIGEST_HEADER));
        if (body.length == 0) {
            return headers.isEmpty() && proof.cdg() == null;
        }
        if (headers.size() != 1 || proof.cdg() == null) {
            return false;
        }
        Matcher matcher = DIGEST_FORMAT.matcher(headers.getFirst());
        if (!matcher.matches()) {
            return false;
        }
        byte[] declared;
        try {
            declared = Base64.getDecoder().decode(matcher.group(1));
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (!Base64.getEncoder().encodeToString(declared).equals(matcher.group(1))) {
            return false; // a different text for the same bytes is not accepted
        }
        byte[] actual = sha256(body);
        byte[] claimed;
        try {
            claimed = Base64.getUrlDecoder().decode(proof.cdg());
        } catch (IllegalArgumentException e) {
            return false;
        }
        return MessageDigest.isEqual(actual, declared) & MessageDigest.isEqual(actual, claimed);
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static void reject(HttpServletResponse response, int status, String code) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        if (status == 401) {
            response.setHeader("WWW-Authenticate", "DPoP error=\"" + code + "\", algs=\"EdDSA\"");
        }
        response.getOutputStream().write(("{\"ok\":false,\"error\":\"" + code + "\"}").getBytes(StandardCharsets.UTF_8));
    }
}
