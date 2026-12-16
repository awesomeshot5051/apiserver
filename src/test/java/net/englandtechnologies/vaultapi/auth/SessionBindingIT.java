package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.LoginTranscript.Purpose;
import net.englandtechnologies.vaultapi.auth.V2Flow.V2User;
import net.englandtechnologies.vaultapi.mfa.Totp;
import net.englandtechnologies.vaultapi.sessionBinding.NonceService;
import net.englandtechnologies.vaultapi.sessionBinding.TestDpop;
import net.englandtechnologies.vaultapi.sessionBinding.TestDpop.Parts;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;

import java.io.ByteArrayOutputStream;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Consumer;

import static net.englandtechnologies.vaultapi.auth.V2Flow.INVALID;
import static net.englandtechnologies.vaultapi.auth.V2Flow.b64;
import static net.englandtechnologies.vaultapi.auth.V2Flow.one;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Session binding end to end (docs/LOGIN_V2_PLAN.md section 6) with the default settings: a session made with an install key
 * only works with proofs of that key, and every way a proof can be wrong is refused. Two things are worth knowing about how the
 * tests ask: they build every proof by hand in {@link TestDpop} (they share no code with the server's parser), and they use
 * {@code POST /v1/auth/keepalive} as the plain authenticated request, because it takes no body, so a refusal can only come from
 * the binding.
 */
@Testcontainers(disabledWithoutDocker = true)
class SessionBindingIT extends IntegrationTest {

    private static final String KEEPALIVE = "/v1/auth/keepalive";
    private static final String BODY = "{\"x\":1}";

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    @Autowired NonceService nonces;
    Api api;
    V2Flow flow;
    V2User alice;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        flow = new V2Flow(api);
        api.superAdmin("root");
        api.account("bob", "user"); // stays on v1
        alice = flow.v2Account("alice");
    }

    // ------------------------------------------------------------------ helpers

    /** A v2 login whose request carries a proof of {@code install}; returns the session token. */
    private String boundLogin(TestDpop install, V2User user) {
        JsonNode begin = flow.begin(user.name());
        byte[] signature = user.key().sign(V2Flow.transcript(Purpose.LOGIN, begin, user.publicKey(), install.thumbprint()).encode());
        String body = "{\"username\":\"" + user.name() + "\",\"challenge\":\"" + begin.path("challenge").asString()
                + "\",\"signature\":\"" + b64(signature) + "\"}";
        MvcResult r = install.send(api, "POST", "/v2/auth/login", null, body);
        assertEquals(200, api.status(r), api.text(r));
        return api.body(r).path("token").asString();
    }

    private MvcResult v1Login(TestDpop install, String name) {
        String body = "{\"username\":\"" + name + "\",\"authKey\":\"" + api.authKey(name, Api.PASSWORD) + "\"}";
        return install == null ? api.post("/v1/auth/login", null, body) : install.send(api, "POST", "/v1/auth/login", null, body);
    }

    /** A request with a proof built by {@code install} and then changed by {@code mutate}. */
    private MvcResult request(TestDpop install, String method, String path, String token, String body, Consumer<Parts> mutate,
                              Consumer<Map<String, String>> headerChange) {
        Parts parts = install.parts(method, path, token, body);
        mutate.accept(parts);
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("DPoP", install.sign(parts));
        if (token != null) {
            headers.put("Authorization", "DPoP " + token);
        }
        if (body != null) {
            headers.put("Content-Digest", TestDpop.contentDigest(body));
        }
        headerChange.accept(headers);
        return api.exchange(method, path, headers, body);
    }

    private MvcResult request(TestDpop install, String token, Consumer<Parts> mutate) {
        return request(install, "POST", KEEPALIVE, token, null, mutate, h -> {
        });
    }

    private TestDpop withNonce() {
        TestDpop install = new TestDpop();
        install.learn(api.get("/v1/health", null));
        return install;
    }

    private void assertProofRefused(MvcResult result) {
        assertEquals(401, api.status(result), api.text(result));
        assertEquals("{\"ok\":false,\"error\":\"invalid_dpop_proof\"}", api.text(result));
        assertNull(result.getResponse().getHeader("Set-Cookie"));
    }

    private void assertNonceRequired(MvcResult result) {
        assertEquals(401, api.status(result), api.text(result));
        assertEquals("{\"ok\":false,\"error\":\"use_dpop_nonce\"}", api.text(result));
        String fresh = result.getResponse().getHeader("DPoP-Nonce");
        assertNotNull(fresh, "the refusal hands out the nonce to use");
        assertTrue(nonces.isValid(fresh));
        assertTrue(result.getResponse().getHeader("WWW-Authenticate").contains("use_dpop_nonce"));
    }

    // ------------------------------------------------------------------ the happy path

    @Test
    void aLoginWithAProofCreatesASessionBoundToThatKeyAndOnlyThatKeyUsesIt() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        assertEquals(install.thumbprint(), one("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
        MvcResult ok = install.send(api, "POST", KEEPALIVE, token, null);
        assertEquals(200, api.status(ok), api.text(ok));
        assertNotNull(ok.getResponse().getHeader("DPoP-Nonce"), "every response carries a nonce");
    }

    @Test
    void aLoginWithoutAProofCreatesAnUnboundSessionThatKeepsWorkingWithBearer() {
        MvcResult r = flow.signIn(alice);
        assertEquals(200, api.status(r), api.text(r));
        String token = api.body(r).path("token").asString();
        assertNull(one("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
        assertEquals(200, api.status(api.post(KEEPALIVE, token, null)));
    }

    @Test
    void aV1LoginWithAProofIsBoundToo() {
        TestDpop install = new TestDpop();
        MvcResult r = v1Login(install, "bob");
        assertEquals(200, api.status(r), api.text(r));
        String token = api.body(r).path("token").asString();
        assertEquals(install.thumbprint(), one("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
        assertEquals(200, api.status(install.send(api, "POST", KEEPALIVE, token, null)));
        assertEquals(401, api.status(api.post(KEEPALIVE, token, null)), "and the bare token is worth nothing");
    }

    // ------------------------------------------------------------------ the token and the key

    @Test
    void aBoundTokenIsRefusedUnderTheBearerSchemeWithOrWithoutAProof() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        MvcResult bare = api.post(KEEPALIVE, token, null);
        assertEquals(401, api.status(bare));
        assertEquals("{\"ok\":false,\"error\":\"invalid_session\"}", api.text(bare));
        // A proof next to a Bearer token is refused outright: the scheme and the proof must agree.
        assertProofRefused(api.exchange("POST", KEEPALIVE, Map.of("Authorization", "Bearer " + token,
                "DPoP", install.proof("POST", KEEPALIVE, token, null)), null));
    }

    @Test
    void aTokenThatWasNeverBoundIsRefusedUnderTheDpopScheme() {
        String token = api.body(flow.signIn(alice)).path("token").asString();
        TestDpop install = withNonce();
        MvcResult r = install.send(api, "POST", KEEPALIVE, token, null);
        assertEquals(401, api.status(r));
        assertEquals("{\"ok\":false,\"error\":\"invalid_session\"}", api.text(r));
    }

    @Test
    void aProofFromAnotherKeyIsRefusedEvenWithEveryClaimCorrect() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        TestDpop thief = withNonce();
        MvcResult r = thief.send(api, "POST", KEEPALIVE, token, null);
        assertEquals(401, api.status(r), "the thief has the token, the nonce and a correct proof, but not the key");
        assertEquals("{\"ok\":false,\"error\":\"invalid_session\"}", api.text(r));
    }

    @Test
    void theDpopSchemeNeedsExactlyOneProof() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        install.learn(api.get("/v1/health", null));
        assertProofRefused(api.exchange("POST", KEEPALIVE, Map.of("Authorization", "DPoP " + token), null));
        // Two DPoP headers: MockMvc sends both when given twice through the builder, so go through exchange with a joined value.
        String one = install.proof("POST", KEEPALIVE, token, null);
        assertProofRefused(api.exchange("POST", KEEPALIVE, Map.of("Authorization", "DPoP " + token, "DPoP", one + "," + one), null));
        assertProofRefused(api.exchange("POST", KEEPALIVE, Map.of("Authorization", "DPoP " + token, "DPoP", ""), null));
    }

    // ------------------------------------------------------------------ replay, time, request, token

    @Test
    void aProofCannotBeUsedTwice() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        install.learn(api.get("/v1/health", null));
        Map<String, String> headers = install.headers("POST", KEEPALIVE, token, null);
        assertEquals(200, api.status(api.exchange("POST", KEEPALIVE, headers, null)));
        MvcResult replay = api.exchange("POST", KEEPALIVE, headers, null);
        assertProofRefused(replay);
        // A fresh proof (another jti) of the same key is fine.
        assertEquals(200, api.status(install.send(api, "POST", KEEPALIVE, token, null)));
    }

    @Test
    void aProofThatIsTooOldOrFromTheFutureIsRefused() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        install.learn(api.get("/v1/health", null));
        long now = Instant.now().getEpochSecond();
        assertProofRefused(request(install, token, p -> p.claims.put("iat", now - 120)));
        assertProofRefused(request(install, token, p -> p.claims.put("iat", now + 120)));
        assertProofRefused(request(install, token, p -> p.claims.put("iat", now - 3600)));
        // Inside the window, either side, is accepted.
        assertEquals(200, api.status(request(install, token, p -> p.claims.put("iat", now - 30))));
        assertEquals(200, api.status(request(install, token, p -> p.claims.put("iat", now + 30))));
    }

    @Test
    void aProofForAnotherTokenMethodOrAddressIsRefused() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        String otherToken = boundLogin(new TestDpop(), flow.v2Account("carol"));
        install.learn(api.get("/v1/health", null));
        // ath of another token.
        assertProofRefused(request(install, token, p -> p.claims.put("ath", TestDpop.b64(TestDpop.sha256(otherToken.getBytes())))));
        // No ath at all with the DPoP scheme.
        assertProofRefused(request(install, token, p -> p.claims.remove("ath")));
        // htm of another method.
        assertProofRefused(request(install, token, p -> p.claims.put("htm", "GET")));
        assertProofRefused(request(install, token, p -> p.claims.put("htm", "post")));
        // htu of another path, another origin, another scheme or port, the origin with a query, a different case.
        assertProofRefused(request(install, token, p -> p.claims.put("htu", TestDpop.ORIGIN + "/v1/auth/logout")));
        assertProofRefused(request(install, token, p -> p.claims.put("htu", "https://evil.test" + KEEPALIVE)));
        assertProofRefused(request(install, token, p -> p.claims.put("htu", "http://etvg.test" + KEEPALIVE)));
        assertProofRefused(request(install, token, p -> p.claims.put("htu", "https://etvg.test:444" + KEEPALIVE)));
        assertProofRefused(request(install, token, p -> p.claims.put("htu", TestDpop.ORIGIN + KEEPALIVE + "?a=1")));
        assertProofRefused(request(install, token, p -> p.claims.put("htu", "https://ETVG.test" + KEEPALIVE)));
        assertProofRefused(request(install, token, p -> p.claims.put("htu", TestDpop.ORIGIN + KEEPALIVE + "/")));
        // And the right one still works.
        assertEquals(200, api.status(request(install, token, p -> {
        })));
    }

    @Test
    void theAddressIsTheConfiguredOneNeverWhatTheRequestHeadersSay() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        install.learn(api.get("/v1/health", null));
        // A proof for the configured origin works whatever Host and forwarded headers the request carries.
        assertEquals(200, api.status(request(install, "POST", KEEPALIVE, token, null, p -> {
        }, h -> {
            h.put("Host", "evil.test");
            h.put("X-Forwarded-Host", "evil.test");
            h.put("X-Forwarded-Proto", "http");
            h.put("Forwarded", "host=evil.test;proto=http");
        })));
        // A proof for the address those headers claim is refused, however well the headers and the proof agree.
        assertProofRefused(request(install, "POST", KEEPALIVE, token, null, p -> p.claims.put("htu", "https://evil.test" + KEEPALIVE), h -> {
            h.put("Host", "evil.test");
            h.put("X-Forwarded-Host", "evil.test");
        }));
    }

    // ------------------------------------------------------------------ the nonce

    @Test
    void aMissingOrWrongNonceIsAnsweredWithTheOneToUse() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        install.learn(api.get("/v1/health", null));
        String good = install.nonce();
        assertNonceRequired(request(install, token, p -> p.claims.remove("nonce")));
        assertNonceRequired(request(install, token, p -> p.claims.put("nonce", "A".repeat(32))));
        assertNonceRequired(request(install, token, p -> p.claims.put("nonce", good.substring(0, 31) + (good.charAt(31) == 'A' ? 'B' : 'A'))));
        assertNonceRequired(request(install, token, p -> p.claims.put("nonce", good.substring(1) + good.charAt(0))));
        assertNonceRequired(request(install, token, p -> p.claims.put("nonce", good + "A")));
        // The answer carries a nonce that works.
        MvcResult refused = request(install, token, p -> p.claims.remove("nonce"));
        install.nonce(refused.getResponse().getHeader("DPoP-Nonce"));
        assertEquals(200, api.status(install.send(api, "POST", KEEPALIVE, token, null)));
    }

    @Test
    void nonceRotationAnOlderNonceWorksForFiveMinutesAndNotAfterOrBefore() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        install.learn(api.get("/v1/health", null));
        Instant now = Instant.now();
        // Issued up to five minutes ago: accepted. Older: refused with a fresh one.
        assertEquals(200, api.status(request(install.nonce(nonces.nonceAt(now.minusSeconds(240))), token, p -> {
        })));
        assertNonceRequired(request(install.nonce(nonces.nonceAt(now.minusSeconds(310))), token, p -> {
        }));
        // From the future (beyond the small allowance for clock differences): refused.
        assertNonceRequired(request(install.nonce(nonces.nonceAt(now.plusSeconds(90))), token, p -> {
        }));
        // Every response carries a nonce, and the one from the refusal replaces the stale one.
        MvcResult refused = request(install.nonce(nonces.nonceAt(now.minusSeconds(400))), token, p -> {
        });
        assertNotEquals(nonces.nonceAt(now.minusSeconds(400)), refused.getResponse().getHeader("DPoP-Nonce"));
        assertEquals(200, api.status(request(install.nonce(refused.getResponse().getHeader("DPoP-Nonce")), token, p -> {
        })));
    }

    // ------------------------------------------------------------------ the body

    @Test
    void aBodyNeedsADigestInTheHeaderAndTheProofThatMatchesWhatWasReceived() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        install.learn(api.get("/v1/health", null));
        Consumer<Parts> none = p -> {
        };
        // Correct.
        assertEquals(200, api.status(request(install, "POST", KEEPALIVE, token, BODY, none, h -> {
        })));
        // A changed body: the proof and the header describe BODY, the request carries something else.
        String changed = "{\"x\":2}";
        assertProofRefused(api.exchange("POST", KEEPALIVE, install.headers("POST", KEEPALIVE, token, BODY), changed));
        // The header is missing.
        assertProofRefused(request(install, "POST", KEEPALIVE, token, BODY, none, h -> h.remove("Content-Digest")));
        // The header is the digest of a different body (the proof is right).
        assertProofRefused(request(install, "POST", KEEPALIVE, token, BODY, none, h -> h.put("Content-Digest", TestDpop.contentDigest(changed))));
        // The proof is for a different body (the header is right).
        assertProofRefused(request(install, "POST", KEEPALIVE, token, BODY, p -> p.claims.put("cdg",
                TestDpop.b64(TestDpop.sha256(changed.getBytes()))), h -> {
        }));
        // The proof has no cdg at all.
        assertProofRefused(request(install, "POST", KEEPALIVE, token, BODY, p -> p.claims.remove("cdg"), h -> {
        }));
        // The header is not exactly sha-256 in the standard form.
        String standard = TestDpop.contentDigest(BODY);
        for (String bad : new String[]{standard.replace("sha-256", "sha-512"), standard.substring(0, standard.length() - 1),
                standard.replace(":", ""), standard + ", sha-512=:AAAA:", standard.replace("=:", "= :"),
                "SHA-256" + standard.substring(7), standard.replace('+', '-').replace('/', '_'),
                standard.substring(0, 11) + (standard.charAt(11) == 'A' ? 'B' : 'A') + standard.substring(12)}) {
            assertProofRefused(request(install, "POST", KEEPALIVE, token, BODY, none, h -> h.put("Content-Digest", bad)));
        }
        // A body with no digest anywhere, and a digest with no body.
        assertProofRefused(request(install, "POST", KEEPALIVE, token, BODY, p -> p.claims.remove("cdg"), h -> h.remove("Content-Digest")));
        assertProofRefused(request(install, "POST", KEEPALIVE, token, null, p -> p.claims.put("cdg",
                TestDpop.b64(TestDpop.sha256(new byte[0]))), h -> {
        }));
        assertProofRefused(request(install, "POST", KEEPALIVE, token, null, none, h -> h.put("Content-Digest", TestDpop.contentDigest(""))));
    }

    @Test
    void aChunkedOrOversizedBodyIsRefusedBeforeAnyOfThatAsBefore() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        install.learn(api.get("/v1/health", null));
        MvcResult chunked = request(install, "POST", KEEPALIVE, token, BODY, p -> {
        }, h -> h.put("Transfer-Encoding", "chunked"));
        assertEquals(411, api.status(chunked));
        assertEquals("{\"ok\":false,\"error\":\"length_required\"}", api.text(chunked));
        String big = "{\"x\":\"" + "a".repeat(17 * 1024) + "\"}";
        MvcResult large = request(install, "POST", KEEPALIVE, token, big, p -> {
        }, h -> {
        });
        assertEquals(413, api.status(large));
        // Exactly at the limit still goes through the digest check.
        String atLimit = "{\"x\":\"" + "a".repeat(16 * 1024 - 8) + "\"}";
        assertEquals(16 * 1024, atLimit.length());
        assertEquals(200, api.status(request(install, "POST", KEEPALIVE, token, atLimit, p -> {
        }, h -> {
        })));
    }

    // ------------------------------------------------------------------ a request that was handed on is the one that was checked

    @Test
    void theBodyTheControllerReadsIsTheOneThatWasHashed() {
        // A real endpoint with a real body: the slot list of a vault account, replaced with a proof, must see the same JSON.
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        install.learn(api.get("/v1/health", null));
        String malformed = "{\"expectedRevision\":0,\"slots\":[]}";
        MvcResult r = install.send(api, "PUT", "/v1/vault/slots", token, malformed);
        // Whatever the vault rules say about this body, it is the vault rules speaking (a 4xx from the controller, with the
        // uniform body), not the binding: the filter handed the body on intact.
        assertTrue(api.status(r) == 400 || api.status(r) == 403 || api.status(r) == 409, api.text(r));
        assertFalse(api.text(r).contains("dpop"), api.text(r));
    }

    // ------------------------------------------------------------------ the second factor

    private static byte[] fromBase32(String text) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int buffer = 0;
        int bits = 0;
        for (char c : text.toCharArray()) {
            buffer = (buffer << 5) | alphabet.indexOf(c);
            bits += 5;
            if (bits >= 8) {
                out.write((buffer >> (bits - 8)) & 0xff);
                bits -= 8;
            }
        }
        return out.toByteArray();
    }

    /** Gives {@code name} an authenticator app through the v1 API (while it is on v1), returns the secret. */
    private byte[] enrollTotp(String name) {
        api.account(name, "user");
        String token = api.token(name);
        JsonNode begin = api.body(api.post("/v1/account/mfa/totp/begin", token,
                "{\"currentAuthKey\":\"" + api.authKey(name, Api.PASSWORD) + "\"}"));
        byte[] secret = fromBase32(begin.path("secret").asString());
        assertEquals(200, api.status(api.post("/v1/account/mfa/totp/confirm", token,
                "{\"code\":\"" + Totp.codeFor(secret, Totp.stepAt(System.currentTimeMillis() / 1000) - 1) + "\"}")));
        return secret;
    }

    private String verifyBody(String mfaToken, byte[] secret) {
        return "{\"mfaToken\":\"" + mfaToken + "\",\"method\":\"totp\",\"code\":\"" + Totp.codeFor(secret,
                Totp.stepAt(System.currentTimeMillis() / 1000)) + "\"}";
    }

    @Test
    void aSignInBoundAtTheFirstStepMustPresentTheSameKeyAtTheSecond() {
        byte[] secret = enrollTotp("mia");
        V2User mia = flow.moveToV2("mia");
        TestDpop install = new TestDpop();
        JsonNode begin = flow.begin("mia");
        String loginBody = "{\"username\":\"mia\",\"challenge\":\"" + begin.path("challenge").asString() + "\",\"signature\":\""
                + b64(mia.key().sign(V2Flow.transcript(Purpose.LOGIN, begin, mia.publicKey(), install.thumbprint()).encode())) + "\"}";
        MvcResult first = install.send(api, "POST", "/v2/auth/login", null, loginBody);
        assertEquals(200, api.status(first), api.text(first));
        String mfaToken = api.body(first).path("mfaToken").asString();
        assertEquals(install.thumbprint(), one("SELECT install_id FROM mfa_challenges"));
        String failedBefore = one("SELECT failed_attempts FROM users WHERE username = 'mia'");
        String sessionsBefore = one("SELECT COUNT(*) FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = 'mia')");

        String body = verifyBody(mfaToken, secret);
        // No proof at all, and a proof of another key: the uniform refusal, and no try is counted, the challenge stays usable.
        MvcResult none = api.post("/v1/auth/mfa/verify", null, body);
        assertEquals(401, api.status(none));
        assertEquals(INVALID, api.text(none));
        MvcResult other = withNonce().send(api, "POST", "/v1/auth/mfa/verify", null, body);
        assertEquals(401, api.status(other));
        assertEquals(INVALID, api.text(other));
        assertEquals(failedBefore, one("SELECT failed_attempts FROM users WHERE username = 'mia'"));
        assertEquals("0", one("SELECT attempts FROM mfa_challenges"));
        assertEquals(sessionsBefore, one("SELECT COUNT(*) FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = 'mia')"),
                "no session was made");

        // The same key finishes it, and the session is bound to that key.
        MvcResult second = install.send(api, "POST", "/v1/auth/mfa/verify", null, body);
        assertEquals(200, api.status(second), api.text(second));
        String token = api.body(second).path("token").asString();
        assertEquals(install.thumbprint(), one("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
        assertEquals(200, api.status(install.send(api, "POST", KEEPALIVE, token, null)));
    }

    @Test
    void aFirstStepThatWasNotBoundIsBoundByTheProofOfTheSecondStep() {
        byte[] secret = enrollTotp("mia");
        MvcResult first = v1Login(null, "mia");
        assertEquals(200, api.status(first), api.text(first));
        assertNull(one("SELECT install_id FROM mfa_challenges"));
        TestDpop install = withNonce();
        MvcResult second = install.send(api, "POST", "/v1/auth/mfa/verify", null, verifyBody(api.body(first).path("mfaToken").asString(), secret));
        assertEquals(200, api.status(second), api.text(second));
        String token = api.body(second).path("token").asString();
        assertEquals(install.thumbprint(), one("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
    }

    // ------------------------------------------------------------------ reauthentication and upgrade carry the key

    @Test
    void theReauthenticationAndUpgradeSignaturesCoverTheKeyTheSessionIsBoundTo() {
        // A v2 account with a bound session: the proof must be made over the session's thumbprint.
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        MvcResult begun = install.send(api, "POST", "/v2/auth/reauth/begin", token, null);
        assertEquals(200, api.status(begun), api.text(begun));
        JsonNode begin = api.body(begun);
        String emptyThumb = proofBody(alice, begin, Purpose.REAUTH, "");
        MvcResult refused = install.send(api, "POST", "/v1/account/mfa/totp/begin", token, "{\"reauth\":" + emptyThumb + "}");
        assertEquals(401, api.status(refused), api.text(refused));
        assertEquals(INVALID, api.text(refused));
        assertEquals("1", one("SELECT failed_attempts FROM users WHERE username = 'alice'"), "a proof over the wrong key is a wrong proof");

        JsonNode second = api.body(install.send(api, "POST", "/v2/auth/reauth/begin", token, null));
        String right = proofBody(alice, second, Purpose.REAUTH, install.thumbprint());
        MvcResult ok = install.send(api, "POST", "/v1/account/mfa/totp/begin", token, "{\"reauth\":" + right + "}");
        assertEquals(200, api.status(ok), api.text(ok));
    }

    private static String proofBody(V2User user, JsonNode begin, Purpose purpose, String thumbprint) {
        byte[] signature = user.key().sign(V2Flow.transcript(purpose, begin, user.publicKey(), thumbprint).encode());
        return "{\"challenge\":\"" + begin.path("challenge").asString() + "\",\"signature\":\"" + b64(signature) + "\"}";
    }

    @Test
    void anUpgradeFromABoundSessionSignsTheSessionsKeyAndAnUnboundOneSignsNone() {
        TestDpop install = new TestDpop();
        MvcResult login = v1Login(install, "bob");
        String token = api.body(login).path("token").asString();
        V2User bob = flow.keyFor("bob");

        JsonNode begin = api.body(install.send(api, "POST", "/v2/auth/upgrade/begin", token, null));
        // Signed with no thumbprint although the session is bound: refused as a bad proof of possession, nothing changes.
        String wrong = V2Flow.upgradeBody(bob, begin, api.authKey("bob", Api.PASSWORD), "");
        MvcResult refused = install.send(api, "POST", "/v2/auth/upgrade", token, wrong);
        assertEquals(400, api.status(refused), api.text(refused));
        assertEquals("V1", one("SELECT auth_scheme FROM users WHERE username = 'bob'"));

        JsonNode again = api.body(install.send(api, "POST", "/v2/auth/upgrade/begin", token, null));
        byte[] signature = bob.key().sign(V2Flow.transcript(Purpose.REGISTER, again, bob.publicKey(), install.thumbprint()).encode());
        String right = "{\"currentAuthKey\":\"" + api.authKey("bob", Api.PASSWORD) + "\",\"publicKey\":\"" + b64(bob.publicKey())
                + "\",\"challenge\":\"" + again.path("challenge").asString() + "\",\"signature\":\"" + b64(signature) + "\"}";
        MvcResult ok = install.send(api, "POST", "/v2/auth/upgrade", token, right);
        assertEquals(200, api.status(ok), api.text(ok));
        assertEquals("V2_PENDING", one("SELECT auth_scheme FROM users WHERE username = 'bob'"));
    }

    // ------------------------------------------------------------------ switch user

    @Test
    void aSwitchedSessionIsBoundToTheSuperAdminsKeyAndAnUnboundSuperAdminGetsAnUnboundOne() {
        TestDpop install = new TestDpop();
        MvcResult login = v1Login(install, "root");
        String root = api.body(login).path("token").asString();
        String target = one("SELECT id FROM users WHERE username = 'bob'");
        String body = "{\"targetUserId\":\"" + target + "\",\"currentAuthKey\":\"" + api.authKey("root", Api.PASSWORD) + "\"}";
        MvcResult switched = install.send(api, "POST", "/v1/admin/switch-user", root, body);
        assertEquals(200, api.status(switched), api.text(switched));
        String token = api.body(switched).path("token").asString();
        assertEquals(install.thumbprint(), one("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
        assertEquals(200, api.status(install.send(api, "POST", KEEPALIVE, token, null)));
        assertEquals(401, api.status(api.post(KEEPALIVE, token, null)), "the switched token is not a bearer token");

        // An unbound SuperAdmin session switches to an unbound one (the default settings allow it).
        String bare = api.token("root");
        MvcResult plain = api.post("/v1/admin/switch-user", bare, body);
        assertEquals(200, api.status(plain), api.text(plain));
        String plainToken = api.body(plain).path("token").asString();
        assertNull(one("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + plainToken + "', 256))"));
    }

    // ------------------------------------------------------------------ logout and keepalive are bound too

    @Test
    void logoutNeedsTheKeyAsWell() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        assertEquals(401, api.status(api.post("/v1/auth/logout", token, null)), "a stolen token cannot even log the owner out");
        assertEquals(200, api.status(install.send(api, "POST", "/v1/auth/logout", token, null)));
        assertEquals(401, api.status(install.send(api, "POST", KEEPALIVE, token, null)));
    }

    // ------------------------------------------------------------------ the nonce header

    @Test
    void everyResponseCarriesANonceAndAnErrorDoesToo() {
        MvcResult ok = api.get("/v1/health", null);
        assertTrue(nonces.isValid(ok.getResponse().getHeader("DPoP-Nonce")));
        MvcResult notFound = api.get("/v1/no-such-path", null);
        assertTrue(nonces.isValid(notFound.getResponse().getHeader("DPoP-Nonce")));
        MvcResult unauthorized = api.post(KEEPALIVE, "A".repeat(43), null);
        assertEquals(401, api.status(unauthorized));
        assertTrue(nonces.isValid(unauthorized.getResponse().getHeader("DPoP-Nonce")));
    }

    @Test
    void nothingAboutAProofIsEverWrittenToTheResponseBodyOrAnErrorCode() {
        TestDpop install = new TestDpop();
        String token = boundLogin(install, alice);
        install.learn(api.get("/v1/health", null));
        String secretish = install.proof("POST", KEEPALIVE, token, null);
        MvcResult r = api.exchange("POST", KEEPALIVE, Map.of("Authorization", "DPoP " + token, "DPoP", secretish + "x"), null);
        assertFalse(api.text(r).contains(token));
        assertFalse(api.text(r).contains(secretish));
    }
}
