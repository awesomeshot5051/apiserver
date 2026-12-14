package net.englandtechnologies.vaultapi.sessionBinding;

import net.englandtechnologies.vaultapi.auth.Ed25519Verifier;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads one DPoP proof (RFC 9449) and checks everything that can be checked without knowing the request: its shape and its
 * signature. What belongs to the request (method, address, time, nonce, token, body) is checked by {@link DpopFilter}.
 *
 * <p>This is the strict parser of docs/LOGIN_V2_PLAN.md section 6.3. It accepts one thing and refuses everything else:</p>
 * <ul>
 * <li>three base64url segments with no padding and no non-canonical encoding, at most 1024 characters in all and at most 512
 * bytes of header;</li>
 * <li>a header with exactly the members {@code typ} (exactly {@code dpop+jwt}), {@code alg} (exactly {@code EdDSA}) and
 * {@code jwk}. So {@code none}, every HMAC, RSA and ECDSA algorithm, and any {@code crit}, {@code kid}, {@code x5c},
 * {@code x5u}, {@code jku} or other member are refused;</li>
 * <li>a {@code jwk} with exactly {@code kty} {@code OKP}, {@code crv} {@code Ed25519} and {@code x}, a canonical encoding of a
 * point of the prime order subgroup. A private member ({@code d}) or anything else is refused;</li>
 * <li>claims with exactly the members {@code jti}, {@code htm}, {@code htu}, {@code iat}, {@code nonce}, {@code ath} and
 * {@code cdg}, each of the right type and size; {@code jti}, {@code htm}, {@code htu} and {@code iat} are required, the others
 * are optional here (the filter decides when they are needed);</li>
 * <li>JSON in which no member appears twice, with nothing after the value, and no comment, {@code NaN} or fractional {@code iat};</li>
 * <li>an Ed25519 signature that is canonical (the JDK refuses a malleated one).</li>
 * </ul>
 *
 * <p>Every refusal is one {@link DpopException} with no detail that depends on the input. Nothing is logged here, and the
 * proof, its signature and its claims never appear in a message.</p>
 */
public final class DpopProofParser {

    /** The most characters a proof may have. */
    public static final int MAX_PROOF_CHARS = 1024;
    /** The most bytes the decoded header may have. */
    public static final int MAX_HEADER_BYTES = 512;
    /** The most bytes the decoded claims may have. */
    public static final int MAX_CLAIMS_BYTES = 640;
    public static final int MAX_HTU_CHARS = 300;
    public static final int MAX_NONCE_CHARS = 64;
    public static final int MIN_JTI_CHARS = 16;
    public static final int MAX_JTI_CHARS = 64;
    /** A base64url SHA-256, as {@code ath} and {@code cdg} are. */
    public static final int DIGEST_CHARS = 43;
    private static final long MAX_IAT = 4_102_444_800L; // 2100-01-01

    private static final Set<String> HEADER_MEMBERS = Set.of("typ", "alg", "jwk");
    private static final Set<String> JWK_MEMBERS = Set.of("kty", "crv", "x");
    private static final Set<String> CLAIM_MEMBERS = Set.of("jti", "htm", "htu", "iat", "nonce", "ath", "cdg");

    private static final JsonMapper MAPPER = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private DpopProofParser() {
    }

    /**
     * What a proof says, after its shape and signature were accepted.
     *
     * @param publicKey  the 32 byte Ed25519 key of the proof
     * @param thumbprint its RFC 7638 thumbprint, base64url, 43 characters
     * @param jti        the proof's unique id
     * @param htm        the HTTP method it was made for
     * @param htu        the address it was made for
     * @param iat        when it was made, seconds since 1970
     * @param nonce      the server nonce it carries, or null
     * @param ath        base64url SHA-256 of the access token it was made for, or null
     * @param cdg        base64url SHA-256 of the request body it was made for, or null
     */
    public record Proof(byte[] publicKey, String thumbprint, String jti, String htm, String htu, long iat, String nonce,
                        String ath, String cdg) {
    }

    /** Why a proof was refused is not told to the client; the code is for tests. */
    public static final class DpopException extends Exception {
        private static final long serialVersionUID = 1L;

        public DpopException(String reason) {
            super(reason, null, false, false);
        }
    }

    /**
     * @throws DpopException for anything that is not exactly a well formed, correctly signed proof
     */
    public static Proof parse(String proof) throws DpopException {
        if (proof == null || proof.isEmpty() || proof.length() > MAX_PROOF_CHARS) {
            throw refuse("size");
        }
        String[] parts = split(proof);
        byte[] header = decode(parts[0], MAX_HEADER_BYTES, "header");
        byte[] claims = decode(parts[1], MAX_CLAIMS_BYTES, "claims");
        byte[] signature = decode(parts[2], Ed25519Verifier.SIGNATURE_BYTES, "signature");
        if (signature.length != Ed25519Verifier.SIGNATURE_BYTES) {
            throw refuse("signature size");
        }

        JsonNode headerNode = readObject(header, "header");
        requireExactMembers(headerNode, HEADER_MEMBERS, HEADER_MEMBERS, "header");
        requireString(headerNode, "typ", "dpop+jwt");
        requireString(headerNode, "alg", "EdDSA");
        JsonNode jwk = headerNode.get("jwk");
        if (jwk == null || !jwk.isObject()) {
            throw refuse("jwk");
        }
        requireExactMembers(jwk, JWK_MEMBERS, JWK_MEMBERS, "jwk");
        requireString(jwk, "kty", "OKP");
        requireString(jwk, "crv", "Ed25519");
        String x = text(jwk, "x");
        byte[] publicKey = decodeCanonical(x, "x");
        if (publicKey.length != Ed25519Verifier.PUBLIC_KEY_BYTES || !Ed25519Verifier.isAcceptablePublicKey(publicKey)) {
            throw refuse("key");
        }

        JsonNode claimsNode = readObject(claims, "claims");
        requireExactMembers(claimsNode, Set.of("jti", "htm", "htu", "iat"), CLAIM_MEMBERS, "claims");
        String jti = text(claimsNode, "jti");
        if (jti.length() < MIN_JTI_CHARS || jti.length() > MAX_JTI_CHARS || !isBase64UrlText(jti)) {
            throw refuse("jti");
        }
        String htm = text(claimsNode, "htm");
        if (htm.length() < 3 || htm.length() > 7 || !htm.chars().allMatch(c -> c >= 'A' && c <= 'Z')) {
            throw refuse("htm");
        }
        String htu = text(claimsNode, "htu");
        if (htu.isEmpty() || htu.length() > MAX_HTU_CHARS || !htu.chars().allMatch(c -> c > 0x20 && c < 0x7f)) {
            throw refuse("htu");
        }
        JsonNode iatNode = claimsNode.get("iat");
        if (!iatNode.isIntegralNumber() || !iatNode.canConvertToLong()) {
            throw refuse("iat");
        }
        long iat = iatNode.longValue();
        if (iat < 0 || iat > MAX_IAT) {
            throw refuse("iat");
        }
        String nonce = optionalText(claimsNode, "nonce");
        if (nonce != null && (nonce.isEmpty() || nonce.length() > MAX_NONCE_CHARS || !isBase64UrlText(nonce))) {
            throw refuse("nonce");
        }
        String ath = optionalDigest(claimsNode, "ath");
        String cdg = optionalDigest(claimsNode, "cdg");

        byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        if (!Ed25519Verifier.verify(publicKey, signingInput, signature)) {
            throw refuse("signature");
        }
        return new Proof(publicKey, thumbprint(x), jti, htm, htu, iat, nonce, ath, cdg);
    }

    /**
     * The RFC 7638 thumbprint of an Ed25519 key: the SHA-256 of {@code {"crv":"Ed25519","kty":"OKP","x":"..."}} (members in
     * alphabetical order, no spaces), base64url without padding.
     */
    public static String thumbprint(String x) {
        String canonical = "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + x + "\"}";
        return Base64.getUrlEncoder().withoutPadding().encodeToString(sha256(canonical.getBytes(StandardCharsets.UTF_8)));
    }

    public static String thumbprint(byte[] publicKey) {
        return thumbprint(Base64.getUrlEncoder().withoutPadding().encodeToString(publicKey));
    }

    /** base64url (no padding) of the SHA-256 of {@code bytes}, as {@code ath} and {@code cdg} are written. */
    public static String digest(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(sha256(bytes));
    }

    // ------------------------------------------------------------------ shape helpers

    private static String[] split(String proof) throws DpopException {
        int first = proof.indexOf('.');
        int second = first < 0 ? -1 : proof.indexOf('.', first + 1);
        if (first <= 0 || second <= first + 1 || second == proof.length() - 1 || proof.indexOf('.', second + 1) >= 0) {
            throw refuse("segments");
        }
        return new String[]{proof.substring(0, first), proof.substring(first + 1, second), proof.substring(second + 1)};
    }

    /** Decodes one segment, refusing padding, a character outside the alphabet, a non-canonical encoding and a long result. */
    private static byte[] decode(String segment, int maxBytes, String what) throws DpopException {
        byte[] bytes = decodeCanonical(segment, what);
        if (bytes.length > maxBytes) {
            throw refuse(what + " size");
        }
        return bytes;
    }

    private static byte[] decodeCanonical(String text, String what) throws DpopException {
        if (text == null || text.isEmpty() || !isBase64UrlText(text)) {
            throw refuse(what + " encoding");
        }
        byte[] bytes;
        try {
            bytes = Base64.getUrlDecoder().decode(text);
        } catch (IllegalArgumentException e) {
            throw refuse(what + " encoding");
        }
        // Different texts must not decode to the same bytes (non-zero trailing bits): the text must be what encoding gives.
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(text)) {
            throw refuse(what + " canonical");
        }
        return bytes;
    }

    private static boolean isBase64UrlText(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static JsonNode readObject(byte[] bytes, String what) throws DpopException {
        // Strict UTF-8 first, then parse the text: the parser is never asked to guess an encoding (it would accept UTF-16 or
        // UTF-32, or skip a byte order mark, none of which a proof may use).
        String json;
        try {
            json = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw refuse(what + " utf8");
        }
        try (JsonParser parser = MAPPER.createParser(json)) {
            JsonNode node = MAPPER.readTree(parser);
            if (parser.nextToken() != null || node == null || !node.isObject()) {
                throw refuse(what + " json");
            }
            return node;
        } catch (JacksonException e) {
            throw refuse(what + " json");
        } catch (RuntimeException e) {
            throw refuse(what + " json");
        }
    }

    private static void requireExactMembers(JsonNode object, Set<String> required, Set<String> allowed, String what)
            throws DpopException {
        List<String> names = new ArrayList<>();
        for (Map.Entry<String, JsonNode> entry : object.properties()) {
            names.add(entry.getKey());
        }
        for (String name : names) {
            if (!allowed.contains(name)) {
                throw refuse(what + " member");
            }
        }
        if (!names.containsAll(required)) {
            throw refuse(what + " missing");
        }
    }

    private static void requireString(JsonNode object, String name, String expected) throws DpopException {
        if (!expected.equals(text(object, name))) {
            throw refuse(name);
        }
    }

    private static String text(JsonNode object, String name) throws DpopException {
        JsonNode node = object.get(name);
        if (node == null || !node.isString()) {
            throw refuse(name);
        }
        return node.stringValue();
    }

    private static String optionalText(JsonNode object, String name) throws DpopException {
        return object.has(name) ? text(object, name) : null;
    }

    private static String optionalDigest(JsonNode object, String name) throws DpopException {
        String value = optionalText(object, name);
        if (value == null) {
            return null;
        }
        if (value.length() != DIGEST_CHARS || decodeCanonical(value, name).length != 32) {
            throw refuse(name);
        }
        return value;
    }

    private static DpopException refuse(String reason) {
        return new DpopException(reason);
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
