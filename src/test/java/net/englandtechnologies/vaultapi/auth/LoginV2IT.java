package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.LoginTranscript.Purpose;
import net.englandtechnologies.vaultapi.mfa.Totp;
import net.englandtechnologies.vaultapi.sessionBinding.TestDpop;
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
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The v2 login end to end through the real application and database: the happy path, and every way of replaying, redirecting
 * or mangling a login message, which must all end in the same uniform failure. Accounts are put on the v2 scheme directly in
 * the database, because the upgrade endpoint is a later step (I5).
 */
@Testcontainers(disabledWithoutDocker = true)
class LoginV2IT extends IntegrationTest {

    private static final String INVALID = "{\"ok\":false,\"error\":\"invalid_credentials\"}";
    private static final String SERVER_ID = "etvg.test";
    /** The cheap Argon2 setting every test account is created with (see {@link Api}). */
    private static final KdfParams KDF = new KdfParams(1, 1, 8192, 1);
    private static final HexFormat HEX = HexFormat.of();

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    @Autowired LoginChallengeService challengeService;
    Api api;
    V2User alice;

    /** An account on the v2 scheme and the key a client would derive for it. */
    private record V2User(String name, TestEd25519 key, byte[] publicKey) {
    }

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("bob", "user"); // stays on v1
        alice = v2Account("alice");
    }

    // ------------------------------------------------------------------ helpers

    private V2User v2Account(String name) {
        api.account(name, "user");
        return moveToV2(name);
    }

    /** Puts an existing v1 account on V2_PENDING, with the key a client would derive for it. */
    private V2User moveToV2(String name) {
        byte[] salt = HEX.parseHex(TestDatabase.query("SELECT HEX(kdf_salt) FROM users WHERE username = '" + name + "'").getFirst());
        TestEd25519 key = new TestEd25519(TestSignKey.seed(Api.PASSWORD.toCharArray(), salt, KDF));
        byte[] publicKey = key.publicKey();
        TestDatabase.execute("UPDATE users SET auth_scheme = 'V2_PENDING', sig_public_key = UNHEX('" + HEX.formatHex(publicKey)
                + "') WHERE username = '" + name + "'");
        return new V2User(name, key, publicKey);
    }

    private JsonNode begin(String name) {
        MvcResult r = api.post("/v2/auth/begin", null, "{\"username\":\"" + name + "\",\"schemes\":[\"sig\"]}");
        assertEquals(200, api.status(r), api.text(r));
        return api.body(r);
    }

    private static byte[] b64(String text) {
        return Base64.getUrlDecoder().decode(text);
    }

    private static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** What the client signs, built from the server's begin answer. */
    private static LoginTranscript transcript(JsonNode begin, byte[] publicKey, String thumbprint) {
        return new LoginTranscript(Purpose.LOGIN, 1, "sig", begin.path("serverId").asString(), begin.path("username").asString(),
                b64(begin.path("challenge").asString()), publicKey, thumbprint, b64(begin.path("salt").asString()),
                new KdfParams(begin.path("kdfVersion").asInt(), begin.path("iterations").asInt(), begin.path("memoryKiB").asInt(),
                        begin.path("parallelism").asInt()));
    }

    private MvcResult loginWith(String name, JsonNode begin, byte[] signature, String thumbprint) {
        String thumb = thumbprint == null || thumbprint.isEmpty() ? "" : ",\"installThumbprint\":\"" + thumbprint + "\"";
        return api.post("/v2/auth/login", null, "{\"username\":\"" + name + "\",\"challenge\":\"" + begin.path("challenge").asString()
                + "\",\"signature\":\"" + b64(signature) + "\"" + thumb + "}");
    }

    private MvcResult signIn(V2User user, JsonNode begin) {
        return loginWith(user.name(), begin, user.key().sign(transcript(begin, user.publicKey(), "").encode()), "");
    }

    private void assertRefused(MvcResult result) {
        assertEquals(401, api.status(result), api.text(result));
        assertEquals(INVALID, api.text(result));
    }

    private static String count(String sql) {
        return TestDatabase.query(sql).getFirst();
    }

    private static String thumb(char c) {
        return String.valueOf(c).repeat(43);
    }

    // ------------------------------------------------------------------ the happy path

    @Test
    void aSignatureOverTheServersChallengeSignsTheAccountIn() {
        JsonNode begin = begin("alice");
        MvcResult result = signIn(alice, begin);
        assertEquals(200, api.status(result), api.text(result));
        JsonNode login = api.body(result);
        assertTrue(login.path("ok").asBoolean());
        assertEquals(43, login.path("token").asString().length());
        assertEquals("alice", login.path("user").path("username").asString());
        assertEquals("USER", login.path("user").path("role").asString());
        assertEquals(900, login.path("idleTimeoutSeconds").asInt());
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", login.path("token").asString(), null)),
                "the session works exactly like a v1 session");
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'SUCCESS'"));
    }

    @Test
    void theBeginAnswerHasTheShapeOfPreloginPlusAChallenge() {
        JsonNode begin = begin("alice");
        assertEquals("sig", begin.path("scheme").asString());
        assertEquals(1, begin.path("version").asInt());
        assertEquals(SERVER_ID, begin.path("serverId").asString());
        assertEquals("alice", begin.path("username").asString());
        assertEquals(32, b64(begin.path("challenge").asString()).length);
        assertEquals(60, begin.path("expiresInSeconds").asInt());
        JsonNode prelogin = api.body(api.post("/v1/auth/prelogin", null, "{\"username\":\"alice\"}"));
        assertEquals(prelogin.path("salt").asString(), begin.path("salt").asString());
        assertEquals(prelogin.path("iterations").asInt(), begin.path("iterations").asInt());
        assertEquals(prelogin.path("memoryKiB").asInt(), begin.path("memoryKiB").asInt());
        assertEquals(prelogin.path("parallelism").asInt(), begin.path("parallelism").asInt());
        assertEquals(prelogin.path("version").asInt(), begin.path("kdfVersion").asInt());
    }

    @Test
    void everyBeginGetsAFreshChallengeAndOnlyTheHashOfItIsStored() throws Exception {
        JsonNode first = begin("alice");
        JsonNode second = begin("alice");
        assertNotEquals(first.path("challenge").asString(), second.path("challenge").asString());
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(b64(first.path("challenge").asString()));
        assertEquals("1", count("SELECT COUNT(*) FROM auth_exchanges WHERE challenge_hash = UNHEX('" + HEX.formatHex(hash) + "')"));
        assertEquals("0", count("SELECT COUNT(*) FROM auth_exchanges WHERE challenge_hash = FROM_BASE64('"
                + Base64.getEncoder().encodeToString(b64(first.path("challenge").asString())) + "')"), "the raw challenge is not stored");
    }

    @Test
    void anUnknownNameGetsAnAnswerOfTheSameShapeThatDoesNotChange() {
        JsonNode known = begin("alice");
        JsonNode unknown = begin("nobody");
        assertEquals(fieldNames(known), fieldNames(unknown));
        assertEquals(known.path("challenge").asString().length(), unknown.path("challenge").asString().length());
        assertEquals(known.path("salt").asString().length(), unknown.path("salt").asString().length());
        // The fake salt is a function of the name, like v1 prelogin, so asking twice cannot tell it from a real account.
        assertEquals(unknown.path("salt").asString(), begin("nobody").path("salt").asString());
        assertEquals(1, new TreeSet<>(List.of(unknown.path("serverId").asString(), known.path("serverId").asString())).size());
        // A challenge row exists for the unknown name too, so asking costs the same.
        assertEquals("1", count("SELECT COUNT(*) FROM auth_exchanges WHERE user_id IS NULL AND challenge_hash = UNHEX('"
                + HEX.formatHex(sha256(b64(unknown.path("challenge").asString()))) + "')"));
    }

    private static TreeSet<String> fieldNames(JsonNode node) {
        TreeSet<String> names = new TreeSet<>();
        node.propertyNames().forEach(names::add);
        return names;
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ replay and redirection

    @Test
    void theSameLoginMessageTwiceWorksOnceAndTheSecondTimeFailsUniformly() {
        JsonNode begin = begin("alice");
        byte[] signature = alice.key().sign(transcript(begin, alice.publicKey(), "").encode());
        assertEquals(200, api.status(loginWith("alice", begin, signature, "")));
        MvcResult replay = loginWith("alice", begin, signature, "");
        assertRefused(replay);
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CHALLENGE'"));
        assertEquals("0", count("SELECT failed_attempts FROM users WHERE username = 'alice'"),
                "replaying a captured message must not count against its owner");
    }

    @Test
    void aReplayedMessageCanNeverLockTheOwnerOut() {
        JsonNode begin = begin("alice");
        byte[] signature = alice.key().sign(transcript(begin, alice.publicKey(), "").encode());
        assertEquals(200, api.status(loginWith("alice", begin, signature, "")));
        for (int i = 0; i < 12; i++) {
            assertRefused(loginWith("alice", begin, signature, ""));
        }
        assertEquals("0", count("SELECT failed_attempts FROM users WHERE username = 'alice'"));
        assertEquals("1", count("SELECT COUNT(*) FROM (SELECT 1 FROM users WHERE username = 'alice' AND locked_until IS NULL) x"));
        assertEquals(200, api.status(signIn(alice, begin("alice"))), "the owner can still sign in");
    }

    @Test
    void anExpiredChallengeIsRefused() {
        JsonNode begin = begin("alice");
        TestDatabase.execute("UPDATE auth_exchanges SET expires_at = NOW(3) - INTERVAL 1 SECOND");
        assertRefused(signIn(alice, begin));
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CHALLENGE'"));
    }

    @Test
    void aChallengeThatWasNeverIssuedIsRefused() {
        JsonNode begin = begin("alice");
        byte[] invented = new byte[32];
        new SecureRandom().nextBytes(invented);
        LoginTranscript transcript = new LoginTranscript(Purpose.LOGIN, 1, "sig", SERVER_ID, "alice", invented, alice.publicKey(), "",
                b64(begin.path("salt").asString()), new KdfParams(1, begin.path("iterations").asInt(), begin.path("memoryKiB").asInt(),
                begin.path("parallelism").asInt()));
        MvcResult r = api.post("/v2/auth/login", null, "{\"username\":\"alice\",\"challenge\":\"" + b64(invented) + "\",\"signature\":\""
                + b64(alice.key().sign(transcript.encode())) + "\"}");
        assertRefused(r);
    }

    @Test
    void aChallengeIssuedForAnotherUserIsRefusedAndNotBurned() {
        V2User carol = v2Account("carol");
        JsonNode forCarol = begin("carol");
        // Alice signs a perfectly good transcript for her own account, but with Carol's challenge.
        LoginTranscript aliceTranscript = new LoginTranscript(Purpose.LOGIN, 1, "sig", SERVER_ID, "alice",
                b64(forCarol.path("challenge").asString()), alice.publicKey(), "", b64(begin("alice").path("salt").asString()), KDF);
        MvcResult stolen = api.post("/v2/auth/login", null, "{\"username\":\"alice\",\"challenge\":\"" + forCarol.path("challenge").asString()
                + "\",\"signature\":\"" + b64(alice.key().sign(aliceTranscript.encode())) + "\"}");
        assertRefused(stolen);
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CHALLENGE'"));
        assertEquals("0", count("SELECT failed_attempts FROM users WHERE username = 'alice'"));
        // The attempt did not use Carol's challenge up: she can still sign in with it.
        assertEquals(200, api.status(signIn(carol, forCarol)));
    }

    @Test
    void aChallengeIsBurnedByAFailedAttempt() {
        JsonNode begin = begin("alice");
        TestEd25519 wrong = new TestEd25519(new byte[32]);
        assertRefused(loginWith("alice", begin, wrong.sign(transcript(begin, alice.publicKey(), "").encode()), ""));
        assertEquals("1", count("SELECT failed_attempts FROM users WHERE username = 'alice'"));
        assertRefused(signIn(alice, begin));
        assertEquals("1", count("SELECT failed_attempts FROM users WHERE username = 'alice'"), "the reuse is a bad challenge, not a second failure");
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CHALLENGE'"));
    }

    @Test
    void aChallengeMadeForAnotherPurposeIsRefusedForLogin() {
        byte[] challenge = challengeService.issue(ExchangePurpose.REAUTH, "alice", userId("alice"), LocalDateTime.now(ZoneOffset.UTC));
        JsonNode begin = begin("alice");
        LoginTranscript transcript = new LoginTranscript(Purpose.LOGIN, 1, "sig", SERVER_ID, "alice", challenge, alice.publicKey(), "",
                b64(begin.path("salt").asString()), KDF);
        MvcResult r = api.post("/v2/auth/login", null, "{\"username\":\"alice\",\"challenge\":\"" + b64(challenge) + "\",\"signature\":\""
                + b64(alice.key().sign(transcript.encode())) + "\"}");
        assertRefused(r);
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CHALLENGE'"));
    }

    private String userId(String name) {
        return count("SELECT id FROM users WHERE username = '" + name + "'");
    }

    @Test
    void aSignatureForADifferentProtocolVersionSchemeOrServerIsRefused() {
        JsonNode b1 = begin("alice");
        assertRefused(loginWith("alice", b1, alice.key().sign(new LoginTranscript(Purpose.LOGIN, 2, "sig", SERVER_ID, "alice",
                b64(b1.path("challenge").asString()), alice.publicKey(), "", b64(b1.path("salt").asString()), KDF).encode()), ""));
        JsonNode b2 = begin("alice");
        assertRefused(loginWith("alice", b2, alice.key().sign(new LoginTranscript(Purpose.LOGIN, 1, "sih", SERVER_ID, "alice",
                b64(b2.path("challenge").asString()), alice.publicKey(), "", b64(b2.path("salt").asString()), KDF).encode()), ""));
        JsonNode b3 = begin("alice");
        assertRefused(loginWith("alice", b3, alice.key().sign(new LoginTranscript(Purpose.LOGIN, 1, "sig", "other.example", "alice",
                b64(b3.path("challenge").asString()), alice.publicKey(), "", b64(b3.path("salt").asString()), KDF).encode()), ""));
        assertEquals("3", count("SELECT failed_attempts FROM users WHERE username = 'alice'"));
    }

    @Test
    void aReauthenticationSignatureCannotBeUsedToLogIn() {
        JsonNode begin = begin("alice");
        LoginTranscript asReauth = new LoginTranscript(Purpose.REAUTH, 1, "sig", SERVER_ID, "alice", b64(begin.path("challenge").asString()),
                alice.publicKey(), "", b64(begin.path("salt").asString()), KDF);
        assertRefused(loginWith("alice", begin, alice.key().sign(asReauth.encode()), ""));
    }

    @Test
    void theInstallKeyThumbprintIsPartOfWhatIsSigned() {
        // The install key is the key of the DPoP proof on the request (docs/LOGIN_V2_PLAN.md 6.2), not a claim in the body.
        TestDpop a = new TestDpop();
        TestDpop b = new TestDpop();
        // Signed for key A, sent with a proof made by key B (an intermediary swapping the binding).
        JsonNode first = begin("alice");
        assertRefused(loginWithProof(first, alice.key().sign(transcript(first, alice.publicKey(), a.thumbprint()).encode()), b));
        // Signed without a key, sent with a proof (an intermediary adding a binding).
        JsonNode second = begin("alice");
        assertRefused(loginWithProof(second, alice.key().sign(transcript(second, alice.publicKey(), "").encode()), a));
        // Signed with a key, sent without a proof (an intermediary stripping the binding).
        JsonNode third = begin("alice");
        assertRefused(loginWith("alice", third, alice.key().sign(transcript(third, alice.publicKey(), a.thumbprint()).encode()), ""));
        // And the matching pair works, and the session is bound to that key.
        JsonNode fourth = begin("alice");
        MvcResult ok = loginWithProof(fourth, alice.key().sign(transcript(fourth, alice.publicKey(), a.thumbprint()).encode()), a);
        assertEquals(200, api.status(ok), api.text(ok));
        assertEquals(a.thumbprint(), count("SELECT install_id FROM sessions ORDER BY created_at DESC LIMIT 1"));
        assertEquals("3", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CREDENTIALS'"), "each wrong binding is a wrong signature");
    }

    /** A login whose request carries a DPoP proof made by {@code install}. */
    private MvcResult loginWithProof(JsonNode begin, byte[] signature, TestDpop install) {
        String body = "{\"username\":\"alice\",\"challenge\":\"" + begin.path("challenge").asString() + "\",\"signature\":\""
                + b64(signature) + "\"}";
        return install.send(api, "POST", "/v2/auth/login", null, body);
    }

    @Test
    void aSignatureMadeWithAnotherKeyIsRefused() {
        JsonNode begin = begin("alice");
        TestEd25519 other = new TestEd25519(TestSignKey.seed("a different password".toCharArray(), new byte[16], KDF));
        assertRefused(loginWith("alice", begin, other.sign(transcript(begin, other.publicKey(), "").encode()), ""));
    }

    @Test
    void twoSimultaneousRequestsWithTheSameMessageOnlyOneWins() throws Exception {
        JsonNode begin = begin("alice");
        byte[] signature = alice.key().sign(transcript(begin, alice.publicKey(), "").encode());
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<Integer>> results = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                results.add(pool.submit(() -> api.status(loginWith("alice", begin, signature, ""))));
            }
            int ok = 0;
            int refused = 0;
            for (Future<Integer> result : results) {
                int status = result.get();
                if (status == 200) {
                    ok++;
                } else if (status == 401) {
                    refused++;
                }
            }
            assertEquals(1, ok, "exactly one of the simultaneous requests may succeed");
            assertEquals(7, refused);
            assertEquals("1", count("SELECT COUNT(*) FROM sessions"));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void expiredChallengesArePurgedAndLiveOnesAreNot() {
        begin("alice");
        begin("alice");
        TestDatabase.execute("UPDATE auth_exchanges SET expires_at = NOW(3) - INTERVAL 10 MINUTE LIMIT 1");
        assertEquals(1, purge());
        assertEquals("1", count("SELECT COUNT(*) FROM auth_exchanges"));
    }

    @Autowired AuthExchangeRepository exchanges;

    private int purge() {
        return exchanges.purgeExpiredBefore(LocalDateTime.now(ZoneOffset.UTC).minusMinutes(5));
    }

    // ------------------------------------------------------------------ uniform failure

    @Test
    void everyKindOfFailureLooksIdentical() {
        V2User dave = v2Account("dave");
        TestDatabase.execute("UPDATE users SET status = 'DISABLED' WHERE username = 'dave'");
        List<MvcResult> failures = new ArrayList<>();

        JsonNode b = begin("alice");
        failures.add(loginWith("alice", b, new TestEd25519(new byte[32]).sign(transcript(b, alice.publicKey(), "").encode()), ""));
        b = begin("nobody");
        failures.add(loginWith("nobody", b, new TestEd25519(new byte[32]).sign(new byte[]{1}), ""));
        failures.add(signIn(dave, begin("dave")));
        JsonNode v1 = begin("bob");
        failures.add(loginWith("bob", v1, new TestEd25519(new byte[32]).sign(new byte[]{1}), ""));

        for (MvcResult r : failures) {
            assertRefused(r);
        }
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CREDENTIALS'"));
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'UNKNOWN_USER'"));
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'DISABLED'"));
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'SCHEME_MISMATCH'"));
    }

    @Test
    void anAccountThatStillSignsInWithV1IsNeverCountedAgainstWhenV2IsTriedFirst() {
        // A client that tries v2 first must not punish v1 accounts: no key means no guessing, so nothing is counted.
        JsonNode begin = begin("bob");
        for (int i = 0; i < 8; i++) {
            assertRefused(loginWith("bob", begin(  "bob"), new TestEd25519(new byte[32]).sign(new byte[]{2}), ""));
        }
        assertEquals("0", count("SELECT failed_attempts FROM users WHERE username = 'bob'"));
        assertEquals("8", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'SCHEME_MISMATCH'"));
        assertNotNull(begin);
        assertEquals(200, api.status(api.loginResult("bob", Api.PASSWORD)), "v1 works as before");
    }

    @Test
    void aWrongSignatureCountsTowardsTheSameLockoutAndALockedAccountRejectsACorrectOne() {
        TestEd25519 wrong = new TestEd25519(new byte[32]);
        for (int i = 0; i < 5; i++) {
            JsonNode begin = begin("alice");
            assertRefused(loginWith("alice", begin, wrong.sign(transcript(begin, alice.publicKey(), "").encode()), ""));
        }
        assertEquals("1", count("SELECT COUNT(*) FROM users WHERE username = 'alice' AND locked_until > NOW(3)"), "five failures lock the account");
        assertRefused(signIn(alice, begin("alice")));
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'LOCKED'"));
        assertRefused(api.loginResult("alice", Api.PASSWORD));
    }

    @Test
    void aSuccessfulSignInClearsTheFailureCounters() {
        TestEd25519 wrong = new TestEd25519(new byte[32]);
        for (int i = 0; i < 3; i++) {
            JsonNode begin = begin("alice");
            assertRefused(loginWith("alice", begin, wrong.sign(transcript(begin, alice.publicKey(), "").encode()), ""));
        }
        assertEquals("3", count("SELECT failed_attempts FROM users WHERE username = 'alice'"));
        assertEquals(200, api.status(signIn(alice, begin("alice"))));
        assertEquals("0", count("SELECT failed_attempts FROM users WHERE username = 'alice'"));
    }

    @Test
    void anAccountThatSignsInWithAPasskeyIsTreatedLikeADisabledOne() {
        TestDatabase.execute("INSERT INTO system_settings (setting_key, setting_value, updated_at) VALUES ('passkey.login_allowed', 'true', NOW(3))",
                "UPDATE users SET passkey_login = 1 WHERE username = 'alice'");
        assertRefused(signIn(alice, begin("alice")));
        assertEquals("1", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'DISABLED'"));
    }

    @Test
    void v1StillWorksForAnAccountWithAV2KeyUntilItsFirstV2Login() {
        assertEquals(200, api.status(api.loginResult("alice", Api.PASSWORD)));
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

    @Test
    void aCorrectSignatureOnAnAccountWithASecondFactorLeavesTheCountersAloneAndAsksForTheCode() {
        // Enrol an authenticator app through the v1 API while the account is still on v1, then move it to v2 and sign in with v2.
        api.account("mia", "user");
        String token = api.token("mia");
        String reauth = "{\"currentAuthKey\":\"" + api.authKey("mia", Api.PASSWORD) + "\"}";
        JsonNode begin = api.body(api.post("/v1/account/mfa/totp/begin", token, reauth));
        byte[] secret = fromBase32(begin.path("secret").asString());
        long step = System.currentTimeMillis() / 1000;
        assertEquals(200, api.status(api.post("/v1/account/mfa/totp/confirm", token,
                "{\"code\":\"" + Totp.codeFor(secret, Totp.stepAt(step) - 1) + "\"}")));
        V2User mia = moveToV2("mia");
        TestEd25519 wrong = new TestEd25519(new byte[32]);
        JsonNode b = begin("mia");
        assertRefused(loginWith("mia", b, wrong.sign(transcript(b, mia.publicKey(), "").encode()), ""));
        assertEquals("1", count("SELECT failed_attempts FROM users WHERE username = 'mia'"));

        MvcResult first = signIn(mia, begin("mia"));
        assertEquals(200, api.status(first), api.text(first));
        JsonNode challenge = api.body(first);
        assertTrue(challenge.path("mfaRequired").asBoolean());
        assertFalse(challenge.has("token"), "no session before the second factor");
        assertEquals("1", count("SELECT failed_attempts FROM users WHERE username = 'mia'"), "the counters are not cleared by the first step");

        MvcResult second = api.post("/v1/auth/mfa/verify", null, "{\"mfaToken\":\"" + challenge.path("mfaToken").asString()
                + "\",\"method\":\"totp\",\"code\":\"" + Totp.codeFor(secret, Totp.stepAt(System.currentTimeMillis() / 1000)) + "\"}");
        assertEquals(200, api.status(second), api.text(second));
        assertEquals(43, api.body(second).path("token").asString().length());
    }

    // ------------------------------------------------------------------ bad input

    @Test
    void malformedRequestsAreBadRequestsWhateverTheAccount() {
        JsonNode begin = begin("alice");
        String good = begin.path("challenge").asString();
        String sig = b64(new byte[64]);
        String[] bodies = {
                "{\"username\":\"alice\",\"challenge\":\"short\",\"signature\":\"" + sig + "\"}",
                "{\"username\":\"alice\",\"challenge\":\"" + good + "\",\"signature\":\"short\"}",
                "{\"username\":\"alice\",\"challenge\":\"" + good + "\",\"signature\":\"" + b64(new byte[63]) + "\"}",
                "{\"username\":\"alice\",\"challenge\":\"" + good + "\",\"signature\":\"" + sig + "\",\"installThumbprint\":\"not a thumbprint\"}",
                "{\"username\":\"al\",\"challenge\":\"" + good + "\",\"signature\":\"" + sig + "\"}",
                "{\"challenge\":\"" + good + "\",\"signature\":\"" + sig + "\"}",
                "{\"username\":\"alice\",\"signature\":\"" + sig + "\"}",
                "{\"username\":\"alice\",\"challenge\":\"" + good + "\"}",
        };
        for (String body : bodies) {
            MvcResult r = api.post("/v2/auth/login", null, body);
            assertEquals(400, api.status(r), body);
        }
        assertEquals("0", count("SELECT failed_attempts FROM users WHERE username = 'alice'"));
        assertEquals(200, api.status(signIn(alice, begin)), "a malformed request does not use the challenge up");
    }

    @Test
    void beginRefusesABadNameAndASchemeListWithoutSig() {
        assertEquals(400, api.status(api.post("/v2/auth/begin", null, "{\"username\":\"al\",\"schemes\":[\"sig\"]}")));
        assertEquals(400, api.status(api.post("/v2/auth/begin", null, "{\"schemes\":[\"sig\"]}")));
        assertEquals(400, api.status(api.post("/v2/auth/begin", null, "{\"username\":\"alice\"}")));
        assertEquals(400, api.status(api.post("/v2/auth/begin", null, "{\"username\":\"alice\",\"schemes\":[]}")));
        assertEquals(400, api.status(api.post("/v2/auth/begin", null, "{\"username\":\"alice\",\"schemes\":[\"opaque\"]}")));
        assertEquals(400, api.status(api.post("/v2/auth/begin", null, "{\"username\":\"alice\",\"schemes\":[null]}")));
        assertEquals(200, api.status(api.post("/v2/auth/begin", null, "{\"username\":\"alice\",\"schemes\":[\"opaque\",\"sig\"]}")),
                "a client that also speaks a newer scheme still gets sig from this server");
    }

    @Test
    void theV1EndpointsAreUntouched() {
        assertEquals(200, api.status(api.post("/v1/auth/prelogin", null, "{\"username\":\"bob\"}")));
        assertEquals(200, api.status(api.loginResult("bob", Api.PASSWORD)));
        assertEquals(404, api.status(api.post("/v3/auth/begin", null, "{}")));
    }
}
