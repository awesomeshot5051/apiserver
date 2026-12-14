package net.englandtechnologies.vaultapi.sessionBinding;

import net.englandtechnologies.vaultapi.sessionBinding.DpopProofParser.DpopException;
import net.englandtechnologies.vaultapi.sessionBinding.DpopProofParser.Proof;
import net.englandtechnologies.vaultapi.sessionBinding.TestDpop.Parts;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.function.Consumer;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Every rule of docs/LOGIN_V2_PLAN.md section 6.3, one by one, then a property test: no input at all can make the parser throw
 * anything but its own refusal, and a proof that was altered anywhere is never accepted. The proofs are built by {@link TestDpop},
 * which writes the JSON by hand and shares no code with the parser.
 */
class DpopProofParserTest {

    private static final String PATH = "/v1/vault/slots";
    private final TestDpop install = new TestDpop();

    private Parts parts() {
        return install.parts("PUT", PATH, "tokentokentokentokentokentokentokentokentok", "{\"a\":1}");
    }

    private static void refused(String proof) {
        assertThrows(DpopException.class, () -> DpopProofParser.parse(proof));
    }

    private void refusedAfter(Consumer<Parts> change) {
        Parts parts = parts();
        change.accept(parts);
        refused(install.sign(parts));
    }

    private static String b64(String text) {
        return TestDpop.b64(text.getBytes(StandardCharsets.UTF_8));
    }

    // ------------------------------------------------------------------ the accepted shape

    @Test
    void aWellFormedProofIsAcceptedAndItsThumbprintIsTheRfc7638One() throws Exception {
        Parts parts = parts();
        Proof proof = DpopProofParser.parse(install.sign(parts));
        assertEquals(install.thumbprint(), proof.thumbprint(), "RFC 7638, computed independently in the test helper");
        assertEquals(parts.claims.get("jti"), proof.jti());
        assertEquals("PUT", proof.htm());
        assertEquals(TestDpop.ORIGIN + PATH, proof.htu());
        assertEquals(parts.claims.get("iat"), proof.iat());
        assertNull(proof.nonce());
        assertNotNull(proof.ath());
        assertNotNull(proof.cdg());
        assertEquals(32, proof.publicKey().length);
    }

    @Test
    void theOptionalClaimsMayBeAbsentButTheRequiredOnesMayNot() throws Exception {
        Parts minimal = install.parts("GET", PATH, null, null);
        Proof proof = DpopProofParser.parse(install.sign(minimal));
        assertNull(proof.ath());
        assertNull(proof.cdg());
        for (String required : List.of("jti", "htm", "htu", "iat")) {
            refusedAfter(p -> p.claims.remove(required));
        }
    }

    /**
     * Known answers from outside this project: the key is RFC 8032 section 7.1 test 1, its thumbprint is the one RFC 8037
     * appendix A.3 prints, and the proof was made by src/test/python/derive_dpop_vector.py (Python, OpenSSL).
     */
    @Test
    void aProofMadeByPythonAndTheThumbprintOfRfc8037AreAccepted() throws Exception {
        assertEquals("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", DpopProofParser.thumbprint("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"));
        Proof proof = DpopProofParser.parse("eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVkRFNBIiwiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiMTFxWUFZS3hDcmZWU183VHlXUUhPZzdoY3ZQYXBpTWxyd0lhYVBjSFVSbyJ9fQ.eyJqdGkiOiI2YTFmMGQ1Mi02YTAyLTRjMWMtOWYwZS0zZjFkOWI4YTBjMTEiLCJodG0iOiJQVVQiLCJodHUiOiJodHRwczovL2V0dmcudGVzdC92MS92YXVsdC9zbG90cyIsImlhdCI6MTc5NzIwMDAwMCwibm9uY2UiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQSIsImF0aCI6IlBFYWVuV3hZZGRONlFfTlQxUGlPWWZ6NEVzWnU3alJYUmxwQXNOcEJVLUEiLCJjZGciOiJVRUdfSDNFOThnUjRRMVBvTDJwS1Uxa3h5MlR4OUxTbHJxXzh0eUNSaXlJIn0.CUop6Fa3kZxCtkiyqslRbpfY08eIq_HJHFz1JQ0NWIloHFZ2-fRMyxH-IfsUAB0-kPB4dWYsl5p4DZ6uVY6FCg");
        assertEquals("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", proof.thumbprint());
        assertEquals("PUT", proof.htm());
        assertEquals("https://etvg.test/v1/vault/slots", proof.htu());
        assertEquals(1797200000L, proof.iat());
        assertEquals(DpopProofParser.digest("token".getBytes(StandardCharsets.US_ASCII)), proof.ath());
        assertEquals(DpopProofParser.digest("{\"x\":1}".getBytes(StandardCharsets.UTF_8)), proof.cdg());
    }

    // ------------------------------------------------------------------ header rules

    @Test
    void onlyEdDsaIsAccepted() {
        for (String alg : List.of("none", "None", "NONE", "HS256", "HS384", "HS512", "RS256", "PS256", "ES256", "ES384", "ES512",
                "EdDSA ", "eddsa", "Ed25519", "ED25519", "")) {
            refusedAfter(p -> p.header.put("alg", alg));
        }
        refusedAfter(p -> p.header.remove("alg"));
        refusedAfter(p -> p.header.put("alg", List.of("EdDSA")));
    }

    @Test
    void theTypeMustBeExactlyDpopJwt() {
        for (String typ : List.of("JWT", "jwt", "DPoP+jwt", "dpop+JWT", "application/dpop+jwt", "dpop+jwt ", "")) {
            refusedAfter(p -> p.header.put("typ", typ));
        }
        refusedAfter(p -> p.header.remove("typ"));
    }

    @Test
    void everyHeaderMemberButTheThreeIsRefused() {
        for (String member : List.of("crit", "kid", "x5c", "x5u", "x5t", "x5t#S256", "jku", "cty", "zip", "b64", "enc", "jwe", "nonce", "extra")) {
            refusedAfter(p -> p.header.put(member, "x"));
        }
        refusedAfter(p -> p.header.put("crit", List.of("exp")));
        refusedAfter(p -> p.header.remove("jwk"));
    }

    @Test
    void theKeyMustBeAnEd25519PublicKeyWithNothingElseInIt() {
        refusedAfter(p -> jwk(p).put("d", TestDpop.b64(new byte[32])));
        refusedAfter(p -> jwk(p).put("use", "sig"));
        refusedAfter(p -> jwk(p).put("alg", "EdDSA"));
        refusedAfter(p -> jwk(p).put("kid", "1"));
        refusedAfter(p -> jwk(p).put("key_ops", "verify"));
        refusedAfter(p -> jwk(p).put("kty", "EC"));
        refusedAfter(p -> jwk(p).put("kty", "okp"));
        refusedAfter(p -> jwk(p).put("crv", "Ed448"));
        refusedAfter(p -> jwk(p).put("crv", "P-256"));
        refusedAfter(p -> jwk(p).put("crv", "X25519"));
        refusedAfter(p -> jwk(p).remove("x"));
        refusedAfter(p -> jwk(p).remove("kty"));
        refusedAfter(p -> jwk(p).remove("crv"));
        refusedAfter(p -> jwk(p).put("x", ""));
        refusedAfter(p -> jwk(p).put("x", TestDpop.b64(new byte[31])));
        refusedAfter(p -> jwk(p).put("x", TestDpop.b64(new byte[33])));
        refusedAfter(p -> p.header.put("jwk", "not an object"));
        refusedAfter(p -> p.header.put("jwk", List.of()));
    }

    @Test
    void aKeyThatIsNotAPointOfTheMainSubgroupIsRefusedEvenWithAValidSignatureStructure() {
        List<byte[]> bad = new ArrayList<>();
        byte[] identity = new byte[32];
        identity[0] = 1; // y = 1, the neutral element
        bad.add(identity);
        bad.add(new byte[32]); // y = 0, a point of order 4
        byte[] minusOne = new byte[32];
        Arrays.fill(minusOne, (byte) 0xff);
        minusOne[0] = (byte) 0xec;
        minusOne[31] = 0x7f; // y = p - 1, a point of order 2
        bad.add(minusOne);
        byte[] nonCanonical = minusOne.clone();
        nonCanonical[0] = (byte) 0xed; // y = p, not reduced
        bad.add(nonCanonical);
        byte[] allOnes = new byte[32];
        Arrays.fill(allOnes, (byte) 0xff); // y >= p
        bad.add(allOnes);
        for (byte[] key : bad) {
            Parts parts = parts();
            jwk(parts).put("x", TestDpop.b64(key));
            refused(install.sign(parts));
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> jwk(Parts parts) {
        return (Map<String, Object>) parts.header.get("jwk");
    }

    // ------------------------------------------------------------------ claim rules

    @Test
    void anUnknownClaimIsRefused() {
        for (String claim : List.of("exp", "nbf", "iss", "sub", "aud", "cnf", "scope", "extra", "JTI")) {
            refusedAfter(p -> p.claims.put(claim, "x"));
        }
    }

    @Test
    void claimsOfTheWrongTypeOrSizeAreRefused() {
        refusedAfter(p -> p.claims.put("iat", "1700000000"));
        refusedAfter(p -> p.claims.put("iat", true));
        refusedAfter(p -> p.claims.put("iat", -1));
        refusedAfter(p -> p.claims.put("iat", 4_102_444_801L));
        refusedAfter(p -> p.claims.put("jti", 12345678901234567L));
        refusedAfter(p -> p.claims.put("jti", "short"));
        refusedAfter(p -> p.claims.put("jti", "x".repeat(65)));
        refusedAfter(p -> p.claims.put("jti", "has space has space"));
        refusedAfter(p -> p.claims.put("jti", "has/slash/has/slash"));
        for (String htm : List.of("put", "Put", "PUT ", "PU", "ABCDEFGH", "", "P-T")) {
            refusedAfter(p -> p.claims.put("htm", htm));
        }
        refusedAfter(p -> p.claims.put("htu", ""));
        refusedAfter(p -> p.claims.put("htu", "https://etvg.test/a b"));
        refusedAfter(p -> p.claims.put("htu", "https://etvg.test/é"));
        refusedAfter(p -> p.claims.put("htu", "https://etvg.test/" + "a".repeat(300)));
        refusedAfter(p -> p.claims.put("nonce", ""));
        refusedAfter(p -> p.claims.put("nonce", "n".repeat(65)));
        refusedAfter(p -> p.claims.put("nonce", "not base64url!"));
        refusedAfter(p -> p.claims.put("ath", "short"));
        refusedAfter(p -> p.claims.put("ath", "A".repeat(44)));
        refusedAfter(p -> p.claims.put("ath", "=".repeat(43)));
        refusedAfter(p -> p.claims.put("ath", 7));
        refusedAfter(p -> p.claims.put("cdg", "short"));
        refusedAfter(p -> p.claims.put("cdg", "B".repeat(43)), "a 43 character value whose last character has leftover bits is not canonical");
    }

    private void refusedAfter(Consumer<Parts> change, String why) {
        Parts parts = parts();
        change.accept(parts);
        assertThrows(DpopException.class, () -> DpopProofParser.parse(install.sign(parts)), why);
    }

    @Test
    void iatMustBeAnIntegerNotAFraction() {
        Parts parts = parts();
        String header = TestDpop.json(parts.header);
        String claims = TestDpop.json(parts.claims);
        long iat = (Long) parts.claims.get("iat");
        for (String bad : List.of(iat + ".0", iat + ".5", iat + "e0", "1.7e9", "\"" + iat + "\"", "null", "NaN", "Infinity")) {
            refused(install.sign(header, claims.replace("\"iat\":" + iat, "\"iat\":" + bad)));
        }
    }

    // ------------------------------------------------------------------ JSON rules

    @Test
    void aRepeatedMemberIsRefusedInTheHeaderTheKeyAndTheClaims() {
        Parts parts = parts();
        String header = TestDpop.json(parts.header);
        String claims = TestDpop.json(parts.claims);
        // Repeated with the same value, and repeated with a different one (the dangerous case: two parsers pick different ones).
        refused(install.sign(header.replace("\"alg\":\"EdDSA\"", "\"alg\":\"EdDSA\",\"alg\":\"EdDSA\""), claims));
        refused(install.sign(header.replace("\"alg\":\"EdDSA\"", "\"alg\":\"none\",\"alg\":\"EdDSA\""), claims));
        refused(install.sign(header.replace("\"kty\":\"OKP\"", "\"kty\":\"OKP\",\"kty\":\"OKP\""), claims));
        refused(install.sign(header.replace("\"crv\":\"Ed25519\"", "\"crv\":\"Ed448\",\"crv\":\"Ed25519\""), claims));
        refused(install.sign(header, claims.replace("\"htm\":\"PUT\"", "\"htm\":\"GET\",\"htm\":\"PUT\"")));
        refused(install.sign(header, claims.replace("\"htm\":\"PUT\"", "\"htm\":\"PUT\",\"htm\":\"PUT\"")));
        String jti = (String) parts.claims.get("jti");
        refused(install.sign(header, claims.replace("\"jti\":\"" + jti + "\"", "\"jti\":\"" + jti + "\",\"jti\":\"" + jti.replace('a', 'b') + "\"")));
    }

    @Test
    void anythingButOneJsonObjectIsRefused() {
        Parts parts = parts();
        String header = TestDpop.json(parts.header);
        String claims = TestDpop.json(parts.claims);
        for (String bad : List.of("", " ", "[]", "[" + claims + "]", "null", "true", "1", "\"x\"", claims + claims, claims + " x",
                claims + "{}", claims.substring(0, claims.length() - 1), "/*c*/" + claims, claims.replace("{", "{//c\n"),
                "﻿" + claims, claims.replace("\"htm\"", "htm"), claims.replace("\"", "'"), claims + ",")) {
            String proof = install.sign(header, bad);
            assertThrows(DpopException.class, () -> DpopProofParser.parse(proof), "accepted claims: " + bad);
        }
        for (String bad : List.of("", "[]", "null", header + header, header + "x", header.replace("\"typ\"", "typ"), "{\"typ\":")) {
            String proof = install.sign(bad, claims);
            assertThrows(DpopException.class, () -> DpopProofParser.parse(proof), "accepted header: " + bad);
        }
    }

    @Test
    void theJsonMustBeUtf8WithNoByteOrderMarkAndNoOtherEncoding() {
        Parts parts = parts();
        String header = TestDpop.json(parts.header);
        String claims = TestDpop.json(parts.claims);
        // The same claims as UTF-16 and UTF-32 (a parser that guesses the encoding would read them), and with a byte order mark.
        byte[][] encoded = {
                claims.getBytes(StandardCharsets.UTF_16LE), claims.getBytes(StandardCharsets.UTF_16BE),
                claims.getBytes(StandardCharsets.UTF_16), claims.getBytes(java.nio.charset.Charset.forName("UTF-32LE")),
                claims.getBytes(java.nio.charset.Charset.forName("UTF-32BE")),
                concat(new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF}, claims.getBytes(StandardCharsets.UTF_8)),
                concat(claims.getBytes(StandardCharsets.UTF_8), new byte[]{(byte) 0xC3}), // a cut off multibyte character
                concat(new byte[]{(byte) 0xFF}, claims.getBytes(StandardCharsets.UTF_8)),
        };
        for (byte[] bytes : encoded) {
            String signingInput = TestDpop.b64(header.getBytes(StandardCharsets.UTF_8)) + "." + TestDpop.b64(bytes);
            String proof = signingInput + "." + TestDpop.b64(install.key().sign(signingInput.getBytes(StandardCharsets.US_ASCII)));
            assertThrows(DpopException.class, () -> DpopProofParser.parse(proof));
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    @Test
    void deeplyNestedJsonIsRefusedWithoutBlowingTheStack() {
        String deep = "[".repeat(300);
        refused(install.sign(deep, TestDpop.json(parts().claims)));
        refused(install.sign(TestDpop.json(parts().header), "{\"jti\":" + deep + "}"));
    }

    // ------------------------------------------------------------------ encoding and size rules

    @Test
    void theSegmentsMustBeThreeUnpaddedCanonicalBase64UrlTexts() {
        String proof = install.sign(parts());
        String[] segments = proof.split("\\.");
        refused(segments[0] + "." + segments[1]);
        refused(proof + ".extra");
        refused(proof + ".");
        refused("." + segments[1] + "." + segments[2]);
        refused(segments[0] + ".." + segments[2]);
        refused(segments[0] + "." + segments[1] + ".");
        refused(proof.replace('.', '~'));
        refused(" " + proof);
        refused(proof + " ");
        refused(proof + "\n");
        refused(segments[0] + "=." + segments[1] + "." + segments[2]);
        refused(segments[0] + "." + segments[1] + "+" + "." + segments[2]);
        refused(segments[0] + "." + segments[1] + "/" + "." + segments[2]);
        refused(segments[0] + "." + segments[1] + "." + segments[2] + "=");
        refused("");
        refused(null);
        refused("...");
    }

    @Test
    void aValueWithLeftoverBitsIsNotAcceptedAsAnotherSpellingOfTheSameBytes() {
        // 32 bytes are 43 characters and the last one carries 2 unused bits. Java's decoder ignores them, so 'x' and the same text
        // with a different last character are the same key to it, but two spellings of one key would be two thumbprints.
        Parts parts = parts();
        String x = (String) jwk(parts).get("x");
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        int checked = 0;
        for (char c : alphabet.toCharArray()) {
            String altered = x.substring(0, 42) + c;
            if (altered.equals(x)) {
                continue;
            }
            assertTrue(Arrays.equals(Base64.getUrlDecoder().decode(altered), Base64.getUrlDecoder().decode(x)) == (alphabet.indexOf(c) / 4 == alphabet.indexOf(x.charAt(42)) / 4));
            if (alphabet.indexOf(c) / 4 == alphabet.indexOf(x.charAt(42)) / 4) {
                Parts spelled = parts();
                jwk(spelled).put("x", altered);
                refused(install.sign(spelled));
                checked++;
            }
        }
        assertEquals(3, checked, "three other spellings of the same 32 bytes exist, and all are refused");
        // The same for the digests and the signature segment.
        for (String claim : List.of("ath", "cdg")) {
            String value = (String) parts().claims.get(claim);
            for (char c : alphabet.toCharArray()) {
                String altered = value.substring(0, 42) + c;
                if (!altered.equals(value) && alphabet.indexOf(c) / 4 == alphabet.indexOf(value.charAt(42)) / 4) {
                    Parts spelled = parts();
                    spelled.claims.put(claim, altered);
                    refused(install.sign(spelled));
                }
            }
        }
        String proof = install.sign(parts());
        String[] segments = proof.split("\\.");
        String signature = segments[2]; // 64 bytes: 86 characters, the last carries 4 unused bits
        int index = alphabet.indexOf(signature.charAt(85));
        for (char c : alphabet.toCharArray()) {
            if (c != signature.charAt(85) && alphabet.indexOf(c) / 16 == index / 16) {
                refused(segments[0] + "." + segments[1] + "." + signature.substring(0, 85) + c);
            }
        }
    }

    @Test
    void sizeLimitsAreEnforced() {
        String proof = install.sign(parts());
        assertTrue(proof.length() < DpopProofParser.MAX_PROOF_CHARS, "a normal proof is well under the limit: " + proof.length());
        // Header over 512 bytes.
        Parts big = parts();
        big.header.put("typ", "dpop+jwt");
        String bigHeader = TestDpop.json(big.header).replace("\"alg\":\"EdDSA\"", "\"alg\":\"EdDSA\",\"pad\":\"" + "x".repeat(520) + "\"");
        refused(install.sign(bigHeader, TestDpop.json(big.claims)));
        // Whole proof over 1024 characters.
        Parts longClaims = parts();
        longClaims.claims.put("htu", TestDpop.ORIGIN + "/" + "a".repeat(280));
        longClaims.claims.put("nonce", "n".repeat(64));
        String long1 = install.sign(longClaims);
        if (long1.length() <= DpopProofParser.MAX_PROOF_CHARS) {
            refused(long1 + "A".repeat(DpopProofParser.MAX_PROOF_CHARS));
        }
        refused("A".repeat(DpopProofParser.MAX_PROOF_CHARS + 1));
        refused(proof + "A".repeat(DpopProofParser.MAX_PROOF_CHARS));
    }

    // ------------------------------------------------------------------ signature rules

    @Test
    void aProofWhoseSignatureOrContentWasChangedIsRefused() {
        String proof = install.sign(parts());
        String[] segments = proof.split("\\.");
        // A different key signs the same content.
        TestDpop other = new TestDpop();
        refused(segments[0] + "." + segments[1] + "." + other.sign(parts()).split("\\.")[2]);
        // Another claim, same signature.
        Parts changed = parts();
        changed.claims.put("htm", "DELETE");
        refused(segments[0] + "." + install.sign(changed).split("\\.")[1] + "." + segments[2]);
        // One bit of the signature.
        byte[] signature = Base64.getUrlDecoder().decode(segments[2]);
        for (int i : new int[]{0, 17, 31, 32, 50, 63}) {
            byte[] flipped = signature.clone();
            flipped[i] ^= 1;
            refused(segments[0] + "." + segments[1] + "." + TestDpop.b64(flipped));
        }
        // Too short and too long.
        refused(segments[0] + "." + segments[1] + "." + TestDpop.b64(Arrays.copyOf(signature, 63)));
        refused(segments[0] + "." + segments[1] + "." + TestDpop.b64(Arrays.copyOf(signature, 65)));
    }

    @Test
    void theMalleableFormOfASignatureIsRefused() throws Exception {
        String proof = install.sign(parts());
        String[] segments = proof.split("\\.");
        byte[] signature = Base64.getUrlDecoder().decode(segments[2]);
        // S + L is another number that satisfies the verification equation. RFC 8032 requires S < L, so it must be refused.
        BigInteger l = BigInteger.ONE.shiftLeft(252).add(new BigInteger("27742317777372353535851937790883648493"));
        byte[] sBytes = new byte[32];
        for (int i = 0; i < 32; i++) {
            sBytes[i] = signature[63 - i]; // little endian to big endian
        }
        BigInteger malleated = new BigInteger(1, sBytes).add(l);
        assertTrue(malleated.bitLength() <= 256);
        byte[] big = malleated.toByteArray();
        byte[] padded = new byte[32];
        for (int i = 0; i < 32 && i < big.length; i++) {
            padded[i] = big[big.length - 1 - i];
        }
        byte[] forged = signature.clone();
        System.arraycopy(padded, 0, forged, 32, 32);
        assertThrows(DpopException.class, () -> DpopProofParser.parse(segments[0] + "." + segments[1] + "." + TestDpop.b64(forged)));
        // The original is fine.
        assertNotNull(DpopProofParser.parse(proof));
    }

    // ------------------------------------------------------------------ properties

    private static final Pattern URL_SAFE = Pattern.compile("[A-Za-z0-9_-]*");

    @Test
    void noInputMakesTheParserThrowAnythingButItsOwnRefusal() throws Exception {
        long seed = 20261213L;
        Random random = new Random(seed);
        String valid = install.sign(parts());
        String other = install.sign(parts()); // another correct proof of the same key: a splice may legitimately turn into it
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/ \"{}[]:,\\\u0000é";
        int accepted = 0;
        for (int i = 0; i < 20_000; i++) {
            String input = switch (i % 5) {
                case 0 -> randomText(random, alphabet, random.nextInt(1500));
                case 1 -> mutate(random, valid, alphabet);
                case 2 -> mutate(random, mutate(random, valid, alphabet), alphabet);
                case 3 -> valid.substring(0, random.nextInt(valid.length()));
                default -> splice(random, valid, other);
            };
            try {
                DpopProofParser.parse(input);
                accepted++;
                // Only the untouched original may be accepted: a mutated copy has to differ in a signed byte or in the signature.
                assertTrue(input.equals(valid) || input.equals(other), "accepted a changed proof (seed " + seed + ", round " + i + ")");
            } catch (DpopException expected) {
                // fine
            } catch (Throwable t) {
                fail("seed " + seed + ", round " + i + ": threw " + t);
            }
        }
        assertTrue(accepted < 20_000 / 5, "almost nothing was accepted, and only the two real proofs");
    }

    @Test
    void aProofSignedByTheRightKeyOverMutatedJsonIsNeverAcceptedUnlessItIsStillExactlyValid() throws Exception {
        // The signature is right here, so only the content rules stand in the way. Mutate the JSON text itself.
        long seed = 20261214L;
        Random random = new Random(seed);
        Parts parts = parts();
        String header = TestDpop.json(parts.header);
        String claims = TestDpop.json(parts.claims);
        String alphabet = "abcdefghijklmnopqrstuvwxyz0123456789\"{}[]:,.-_ \\/\u0000\né";
        Pattern jti = Pattern.compile("[A-Za-z0-9_-]{16,64}");
        for (int i = 0; i < 20_000; i++) {
            String h = i % 2 == 0 ? mutate(random, header, alphabet) : header;
            String c = i % 2 == 1 ? mutate(random, claims, alphabet) : claims;
            if (h.equals(header) && c.equals(claims)) {
                continue;
            }
            try {
                Proof proof = DpopProofParser.parse(install.sign(h, c));
                // If it was accepted, then what it says still has the exact shape: the mutation fell inside a value that allows it.
                assertEquals("PUT", proof.htm().length() <= 7 ? "PUT" : "?", "round " + i + ": " + c);
                assertTrue(jti.matcher(proof.jti()).matches());
                assertTrue(proof.htu().chars().allMatch(ch -> ch > 0x20 && ch < 0x7f));
                assertEquals(43, proof.thumbprint().length());
                assertTrue(URL_SAFE.matcher(proof.thumbprint()).matches());
            } catch (DpopException expected) {
                // fine
            } catch (AssertionError e) {
                throw e;
            } catch (Throwable t) {
                fail("seed " + seed + ", round " + i + ": threw " + t + " for " + h + " / " + c);
            }
        }
    }

    private static String randomText(Random random, String alphabet, int length) {
        StringBuilder out = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            out.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        return out.toString();
    }

    /** Replaces, inserts or deletes one to three characters. Never returns the input unchanged. */
    private static String mutate(Random random, String text, String alphabet) {
        String out = text;
        do {
            StringBuilder sb = new StringBuilder(text);
            int edits = 1 + random.nextInt(3);
            for (int e = 0; e < edits && sb.length() > 0; e++) {
                int at = random.nextInt(sb.length());
                switch (random.nextInt(3)) {
                    case 0 -> sb.setCharAt(at, alphabet.charAt(random.nextInt(alphabet.length())));
                    case 1 -> sb.insert(at, alphabet.charAt(random.nextInt(alphabet.length())));
                    default -> sb.deleteCharAt(at);
                }
            }
            out = sb.toString();
        } while (out.equals(text));
        return out;
    }

    /** The head of one proof and the tail of another. */
    private static String splice(Random random, String a, String b) {
        int cut = 1 + random.nextInt(Math.min(a.length(), b.length()) - 1);
        String spliced = a.substring(0, cut) + b.substring(cut);
        return spliced.equals(a) ? spliced + "x" : spliced;
    }
}
