package net.englandtechnologies.vaultapi.sessionBinding;

import net.englandtechnologies.vaultapi.auth.TestEd25519;
import net.englandtechnologies.vaultapi.support.Api;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * An install key and the proofs it makes, for the tests: what the client of step I7 does, written independently of the
 * server's parser (it builds the JSON by hand), so the two can disagree.
 */
public final class TestDpop {

    /** What the tests configure as {@code vault.security.public-origin}. */
    public static final String ORIGIN = "https://etvg.test";

    private final TestEd25519 key;
    private final String x;
    private String nonce;

    public TestDpop() {
        this(randomSeed());
    }

    public TestDpop(byte[] seed) {
        this.key = new TestEd25519(seed);
        this.x = b64(key.publicKey());
    }

    private static byte[] randomSeed() {
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        return seed;
    }

    public static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** RFC 7638, written out here on purpose and not taken from the server. */
    public String thumbprint() {
        return b64(sha256(("{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + x + "\"}").getBytes(StandardCharsets.UTF_8)));
    }

    public String publicKeyText() {
        return x;
    }

    public TestEd25519 key() {
        return key;
    }

    /** The nonce this key last learned from a response. */
    public String nonce() {
        return nonce;
    }

    public TestDpop nonce(String value) {
        this.nonce = value;
        return this;
    }

    /** Remembers the nonce a response carried. */
    public void learn(MvcResult result) {
        String header = result.getResponse().getHeader("DPoP-Nonce");
        if (header != null) {
            nonce = header;
        }
    }

    // ------------------------------------------------------------------ building a proof

    /** The header and claims of a proof, as ordered maps a test can change before it is signed. */
    public static final class Parts {
        public final Map<String, Object> header = new LinkedHashMap<>();
        public final Map<String, Object> claims = new LinkedHashMap<>();
    }

    /** A complete, valid proof for this request, as parts. {@code token} and {@code body} may be null. */
    public Parts parts(String method, String path, String token, String body) {
        Parts parts = new Parts();
        parts.header.put("typ", "dpop+jwt");
        parts.header.put("alg", "EdDSA");
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "OKP");
        jwk.put("crv", "Ed25519");
        jwk.put("x", x);
        parts.header.put("jwk", jwk);
        parts.claims.put("jti", UUID.randomUUID().toString());
        parts.claims.put("htm", method);
        parts.claims.put("htu", ORIGIN + path);
        parts.claims.put("iat", Instant.now().getEpochSecond());
        if (nonce != null) {
            parts.claims.put("nonce", nonce);
        }
        if (token != null) {
            parts.claims.put("ath", b64(sha256(token.getBytes(StandardCharsets.US_ASCII))));
        }
        if (body != null && !body.isEmpty()) {
            parts.claims.put("cdg", b64(sha256(body.getBytes(StandardCharsets.UTF_8))));
        }
        return parts;
    }

    /** Signs the parts as they are (the tests change them first to make a hostile proof). */
    public String sign(Parts parts) {
        return sign(json(parts.header), json(parts.claims));
    }

    /** Signs exactly these two JSON texts. */
    public String sign(String headerJson, String claimsJson) {
        String signingInput = b64(headerJson.getBytes(StandardCharsets.UTF_8)) + "." + b64(claimsJson.getBytes(StandardCharsets.UTF_8));
        return signingInput + "." + b64(key.sign(signingInput.getBytes(StandardCharsets.US_ASCII)));
    }

    public String proof(String method, String path, String token, String body) {
        return sign(parts(method, path, token, body));
    }

    /** The header a client sends for a body: {@code sha-256=:base64:}. */
    public static String contentDigest(String body) {
        return "sha-256=:" + Base64.getEncoder().encodeToString(sha256(body.getBytes(StandardCharsets.UTF_8))) + ":";
    }

    /**
     * The headers of a correct request: the proof, and for a body its digest, and for a token the {@code DPoP} scheme.
     */
    public Map<String, String> headers(String method, String path, String token, String body) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("DPoP", proof(method, path, token, body));
        if (token != null) {
            headers.put("Authorization", "DPoP " + token);
        }
        if (body != null && !body.isEmpty()) {
            headers.put("Content-Digest", contentDigest(body));
        }
        return headers;
    }

    /**
     * Sends a correct request and remembers the nonce of the answer. Fetches a nonce first if this key has none.
     */
    public MvcResult send(Api api, String method, String path, String token, String body) {
        if (nonce == null) {
            learn(api.get("/v1/health", null));
        }
        MvcResult result = api.exchange(method, path, headers(method, path, token, body), body);
        learn(result);
        return result;
    }

    // ------------------------------------------------------------------ JSON, by hand

    static String json(Map<String, Object> map) {
        StringBuilder out = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Object> entry : map.entrySet()) {
            if (!first) {
                out.append(',');
            }
            first = false;
            out.append('"').append(entry.getKey()).append("\":").append(value(entry.getValue()));
        }
        return out.append('}').toString();
    }

    @SuppressWarnings("unchecked")
    private static String value(Object value) {
        if (value instanceof Map<?, ?> map) {
            return json((Map<String, Object>) map);
        }
        if (value instanceof Number || value instanceof Boolean || value == null) {
            return String.valueOf(value);
        }
        return "\"" + value.toString().replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }
}
