package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.LoginTranscript.Purpose;
import net.englandtechnologies.vaultapi.auth.V2Flow.V2User;
import net.englandtechnologies.vaultapi.config.LoginV2Settings;
import net.englandtechnologies.vaultapi.config.VaultProperties;
import net.englandtechnologies.vaultapi.maintenance.CleanupTask;
import net.englandtechnologies.vaultapi.mfa.MfaRepository;
import net.englandtechnologies.vaultapi.mfa.Totp;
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
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static net.englandtechnologies.vaultapi.auth.V2Flow.INVALID;
import static net.englandtechnologies.vaultapi.auth.V2Flow.b64;
import static net.englandtechnologies.vaultapi.auth.V2Flow.one;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Step I5: moving an account from the v1 login to the v2 login, the first-login flip, the retention period for the v1 hash, the
 * administrator's list of accounts still on v1, and the guarantee that a failed upgrade changes nothing.
 */
@Testcontainers(disabledWithoutDocker = true)
class UpgradeIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    @Autowired SessionRepository sessions;
    @Autowired LoginAttemptRepository attempts;
    @Autowired MfaRepository mfaRepository;
    @Autowired AuthExchangeRepository exchanges;
    @Autowired UserRepository users;
    @Autowired LoginV2Settings loginSettings;
    @Autowired RateLimiters limiters;
    @Autowired VaultProperties properties;
    @Autowired Clock clock;
    Api api;
    V2Flow flow;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        flow = new V2Flow(api);
        api.superAdmin("root");
        api.account("alice", "user");
    }

    private String snapshot(String name) {
        return one("SELECT CONCAT_WS('|', auth_scheme, IFNULL(HEX(sig_public_key), 'nokey'), IFNULL(auth_hash, 'nohash'), "
                + "IFNULL(v2_upgraded_at, 'never'), HEX(kdf_salt)) FROM users WHERE username = '" + name + "'");
    }

    private String failures(String name) {
        return one("SELECT failed_attempts FROM users WHERE username = '" + name + "'");
    }

    private MvcResult upgrade(String token, String body) {
        return api.post("/v2/auth/upgrade", token, body);
    }

    // ------------------------------------------------------------------ the happy path and what follows it

    @Test
    void anAccountUpgradesFlipsAtItsFirstV2LoginThenRefusesV1AndKeepsItsHashForTheRollbackWindow() {
        String token = api.token("alice");
        V2User alice = flow.keyFor("alice");
        String hashBefore = one("SELECT auth_hash FROM users WHERE username = 'alice'");

        MvcResult done = upgrade(token, flow.upgradeBody(alice, token));
        assertEquals(200, api.status(done), api.text(done));
        assertEquals("{\"ok\":true,\"scheme\":\"V2_PENDING\"}", api.text(done));
        assertEquals("V2_PENDING", one("SELECT auth_scheme FROM users WHERE username = 'alice'"));
        assertEquals(V2Flow.HEX.formatHex(alice.publicKey()).toUpperCase(), one("SELECT HEX(sig_public_key) FROM users WHERE username = 'alice'"));
        assertEquals(hashBefore, one("SELECT auth_hash FROM users WHERE username = 'alice'"), "the v1 hash is kept");
        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'alice' AND v2_upgraded_at IS NULL"), "not active yet");

        // Until its first v2 login the account still signs in with v1, so a client that fails to use v2 is never locked out.
        assertEquals(200, api.status(api.loginResult("alice", Api.PASSWORD)));
        assertEquals("V2_PENDING", one("SELECT auth_scheme FROM users WHERE username = 'alice'"), "a v1 login does not flip it");

        // The first v2 login flips it.
        assertEquals(200, api.status(flow.signIn(alice)));
        assertEquals("V2", one("SELECT auth_scheme FROM users WHERE username = 'alice'"));
        String activatedAt = one("SELECT v2_upgraded_at FROM users WHERE username = 'alice'");
        assertNotEquals("never", activatedAt);
        assertEquals(hashBefore, one("SELECT auth_hash FROM users WHERE username = 'alice'"), "the hash stays during the retention period");

        // From then on v1 is refused: the uniform answer, nothing counted, and a quiet audit row.
        MvcResult v1 = api.loginResult("alice", Api.PASSWORD);
        assertEquals(401, api.status(v1));
        assertEquals(INVALID, api.text(v1));
        assertEquals("0", failures("alice"));
        assertEquals("1", one("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'SCHEME_MISMATCH'"));
        // A second v2 login does not restart the retention clock.
        assertEquals(200, api.status(flow.signIn(alice)));
        assertEquals(activatedAt, one("SELECT v2_upgraded_at FROM users WHERE username = 'alice'"));
    }

    @Test
    void theFirstV2LoginFlipsTheAccountOnlyOnce() throws Exception {
        String token = api.token("alice");
        V2User alice = flow.keyFor("alice");
        assertEquals(200, api.status(upgrade(token, flow.upgradeBody(alice, token))));
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Future<Integer>> results = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                results.add(pool.submit(() -> api.status(flow.signIn(alice))));
            }
            for (Future<Integer> f : results) {
                assertEquals(200, f.get());
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals("V2", one("SELECT auth_scheme FROM users WHERE username = 'alice'"));
        assertEquals("1", one("SELECT COUNT(DISTINCT v2_upgraded_at) FROM users WHERE username = 'alice'"));
    }

    // ------------------------------------------------------------------ the retention period

    private CleanupTask cleanup() {
        return new CleanupTask(sessions, attempts, mfaRepository, exchanges, users, loginSettings, limiters, properties, clock);
    }

    @Test
    void theCleanupTaskClearsTheV1HashFourteenDaysAfterTheFirstV2LoginAndNotBefore() {
        api.account("early", "user");
        api.account("late", "user");
        api.account("waiting", "user");
        flow.moveToV2Active("early", 13);
        flow.moveToV2Active("late", 15);
        flow.moveToV2("waiting"); // upgraded, no v2 login yet: there is no clock running
        assertEquals(Duration14, loginSettings.loginV2().v1HashRetention(), "the default retention is 14 days");

        cleanup().purge();

        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'late' AND auth_hash IS NULL"), "15 days: cleared");
        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'early' AND auth_hash IS NOT NULL"), "13 days: kept");
        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'waiting' AND auth_hash IS NOT NULL"), "no v2 login yet: kept");
        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'alice' AND auth_hash IS NOT NULL"), "a v1 account is never touched");
        // Clearing the hash does not stop the account signing in with v2, and v1 stays refused for it.
        assertEquals(200, api.status(flow.signIn(flow.keyFor("late"))));
        assertEquals(401, api.status(api.loginResult("late", Api.PASSWORD)));
    }

    private static final java.time.Duration Duration14 = java.time.Duration.ofDays(14);

    @Test
    void v1IsRefusedForAnUpgradedAccountThroughoutTheRetentionPeriod() {
        flow.moveToV2Active("alice", 1);
        for (int day : new int[]{1, 7, 13}) {
            TestDatabase.execute("UPDATE users SET v2_upgraded_at = NOW(3) - INTERVAL " + day + " DAY WHERE username = 'alice'");
            cleanup().purge();
            MvcResult r = api.loginResult("alice", Api.PASSWORD);
            assertEquals(401, api.status(r), "day " + day);
            assertEquals(INVALID, api.text(r));
            assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'alice' AND auth_hash IS NOT NULL"),
                    "the hash is still there on day " + day + " for the rollback");
        }
        assertEquals("0", failures("alice"));
    }

    // ------------------------------------------------------------------ a failed upgrade changes nothing

    @Test
    void everyFailureLeavesTheAccountExactlyAsItWas() {
        String token = api.token("alice");
        V2User alice = flow.keyFor("alice");
        V2User other = new V2User("alice", new TestEd25519(new byte[32]), new TestEd25519(new byte[32]).publicKey());
        String before = snapshot("alice");
        String goodKey = api.authKey("alice", Api.PASSWORD);

        // The proof of possession is made by another key.
        JsonNode b1 = flow.beginUpgrade(token);
        String bySomeoneElse = V2Flow.upgradeBody(alice, b1, goodKey, "")
                .replaceAll("\"signature\":\"[^\"]+\"", "\"signature\":\"" + b64(other.key().sign(new byte[]{1})) + "\"");
        assertEquals(400, api.status(upgrade(token, bySomeoneElse)));
        // ... which burned the challenge, so the same challenge with a correct signature is refused.
        assertEquals(401, api.status(upgrade(token, V2Flow.upgradeBody(alice, b1, goodKey, ""))), "the challenge was used up");

        // A key that must not be registered.
        JsonNode b2 = flow.beginUpgrade(token);
        String smallOrder = V2Flow.upgradeBody(alice, b2, goodKey, "")
                .replaceAll("\"publicKey\":\"[^\"]+\"", "\"publicKey\":\"" + b64(V2Flow.HEX.parseHex("0100000000000000000000000000000000000000000000000000000000000000")) + "\"");
        assertEquals(400, api.status(upgrade(token, smallOrder)));

        // A key that signed for a different account's salt (the transcript does not match what the server rebuilds).
        JsonNode b3 = flow.beginUpgrade(token);
        byte[] wrongSalt = other.key().sign(new LoginTranscript(Purpose.REGISTER, 1, "sig", V2Flow.SERVER_ID, "alice",
                b64(b3.path("challenge").asString()), alice.publicKey(), "", new byte[16], V2Flow.KDF).encode());
        String badTranscript = V2Flow.upgradeBody(alice, b3, goodKey, "").replaceAll("\"signature\":\"[^\"]+\"", "\"signature\":\"" + b64(wrongSalt) + "\"");
        assertEquals(400, api.status(upgrade(token, badTranscript)));

        // A challenge made for another purpose, another user, or one that expired.
        JsonNode reauth = flow.beginReauth(token);
        assertEquals(401, api.status(upgrade(token, V2Flow.upgradeBody(alice, reauth, goodKey, ""))), "a reauthentication challenge");
        JsonNode login = flow.begin("alice");
        assertEquals(401, api.status(upgrade(token, V2Flow.upgradeBody(alice, login, goodKey, ""))), "a login challenge");
        api.account("carol", "user");
        String carolToken = api.token("carol");
        JsonNode forCarol = flow.beginUpgrade(carolToken);
        assertEquals(401, api.status(upgrade(token, V2Flow.upgradeBody(alice, forCarol, goodKey, ""))), "another user's challenge");
        JsonNode expired = flow.beginUpgrade(token);
        TestDatabase.execute("UPDATE auth_exchanges SET expires_at = NOW(3) - INTERVAL 1 SECOND");
        assertEquals(401, api.status(upgrade(token, V2Flow.upgradeBody(alice, expired, goodKey, ""))), "an expired challenge");

        // Malformed requests.
        JsonNode b4 = flow.beginUpgrade(token);
        for (String body : new String[]{
                V2Flow.upgradeBody(alice, b4, "short", ""),
                V2Flow.upgradeBody(alice, b4, goodKey, "").replaceAll("\"publicKey\":\"[^\"]+\"", "\"publicKey\":\"short\""),
                V2Flow.upgradeBody(alice, b4, goodKey, "").replaceAll("\"challenge\":\"[^\"]+\"", "\"challenge\":\"short\""),
                V2Flow.upgradeBody(alice, b4, goodKey, "").replaceAll("\"signature\":\"[^\"]+\"", "\"signature\":\"short\""),
                "{}"}) {
            assertEquals(400, api.status(upgrade(token, body)), body);
        }

        assertEquals(before, snapshot("alice"), "scheme, key, hash, activation time and salt are all exactly as they were");
        assertEquals("0", failures("alice"), "none of the above tested the password, so none was counted");

        // And a correct request still works afterwards: nothing above spoiled the account.
        assertEquals(200, api.status(upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), goodKey, ""))));
    }

    @Test
    void aWrongV1ProofIsCountedAndChangesNothingElse() {
        String token = api.token("alice");
        V2User alice = flow.keyFor("alice");
        String before = snapshot("alice");
        for (int i = 1; i <= 2; i++) {
            MvcResult r = upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), "A".repeat(43), ""));
            assertEquals(401, api.status(r));
            assertEquals(INVALID, api.text(r));
            assertEquals(String.valueOf(i), failures("alice"));
        }
        assertEquals(before, snapshot("alice"));
        assertEquals("2", one("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CREDENTIALS'"));
    }

    @Test
    void fiveWrongProofsLockTheAccountAndALockedAccountCannotUpgrade() {
        String token = api.token("alice");
        V2User alice = flow.keyFor("alice");
        for (int i = 0; i < 5; i++) {
            upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), "A".repeat(43), ""));
        }
        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'alice' AND locked_until > NOW(3)"));
        String goodKey = api.authKey("alice", Api.PASSWORD);
        // Locked: not even a correct request goes through.
        assertEquals(401, api.status(upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), goodKey, ""))));
        assertEquals("V1", one("SELECT auth_scheme FROM users WHERE username = 'alice'"));
    }

    @Test
    void anAccountThatIsAlreadyOnV2CannotUpgradeAgain() {
        String token = api.token("alice");
        V2User alice = flow.keyFor("alice");
        String goodKey = api.authKey("alice", Api.PASSWORD);
        assertEquals(200, api.status(upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), goodKey, ""))));
        String pendingState = snapshot("alice");
        assertEquals(400, api.status(upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), goodKey, ""))), "V2_PENDING");
        assertEquals(pendingState, snapshot("alice"));
        flow.moveToV2Active("alice", 0);
        String activeState = snapshot("alice");
        assertEquals(400, api.status(upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), goodKey, ""))), "V2");
        assertEquals(activeState, snapshot("alice"));
    }

    @Test
    void theSessionRulesApply() {
        V2User alice = flow.keyFor("alice");
        String goodKey = api.authKey("alice", Api.PASSWORD);
        String body = V2Flow.upgradeBody(alice, flow.begin("alice"), goodKey, "");
        assertEquals(401, api.status(upgrade(null, body)), "no session");
        assertEquals(401, api.status(upgrade("A".repeat(43), body)), "a session that does not exist");

        String token = api.token("alice");
        // A session that still has to set up a second factor may do nothing else, an upgrade included.
        TestDatabase.execute("UPDATE users SET mfa_required = 1 WHERE username = 'alice'");
        MvcResult mustSetUp = upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), goodKey, ""));
        assertEquals(403, api.status(mustSetUp));
        TestDatabase.execute("UPDATE users SET mfa_required = 0 WHERE username = 'alice'");

        // A switched session is the SuperAdmin acting as someone else: it may not change their credentials.
        String rootToken = api.token("root");
        MvcResult switched = api.post("/v1/admin/switch-user", rootToken, "{\"targetUserId\":\"" + one("SELECT id FROM users WHERE username = 'alice'")
                + "\",\"currentAuthKey\":\"" + api.authKey("root", Api.PASSWORD) + "\"}");
        String switchedToken = api.body(switched).path("token").asString();
        assertEquals(403, api.status(upgrade(switchedToken, body)));
        assertEquals("V1", one("SELECT auth_scheme FROM users WHERE username = 'alice'"));
    }

    @Test
    void twoSimultaneousUpgradesOnlyOneWins() throws Exception {
        String token = api.token("alice");
        V2User alice = flow.keyFor("alice");
        String body = V2Flow.upgradeBody(alice, flow.beginUpgrade(token), api.authKey("alice", Api.PASSWORD), "");
        ExecutorService pool = Executors.newFixedThreadPool(6);
        try {
            List<Future<Integer>> results = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                results.add(pool.submit(() -> api.status(upgrade(token, body))));
            }
            int ok = 0;
            for (Future<Integer> f : results) {
                if (f.get() == 200) {
                    ok++;
                }
            }
            assertEquals(1, ok);
        } finally {
            pool.shutdownNow();
        }
        assertEquals("V2_PENDING", one("SELECT auth_scheme FROM users WHERE username = 'alice'"));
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

    private record Enrolled(byte[] secret, List<String> recoveryCodes) {
    }

    /** Turns the authenticator app on for alice (through the v1 API: she is still on v1). */
    private Enrolled enrol(String token) {
        String reauth = "{\"currentAuthKey\":\"" + api.authKey("alice", Api.PASSWORD) + "\"}";
        JsonNode begin = api.body(api.post("/v1/account/mfa/totp/begin", token, reauth));
        byte[] secret = fromBase32(begin.path("secret").asString());
        long now = System.currentTimeMillis() / 1000;
        MvcResult confirm = api.post("/v1/account/mfa/totp/confirm", token, "{\"code\":\"" + Totp.codeFor(secret, Totp.stepAt(now) - 1) + "\"}");
        assertEquals(200, api.status(confirm), api.text(confirm));
        List<String> codes = new ArrayList<>();
        api.body(confirm).path("recoveryCodes").forEach(n -> codes.add(n.asString()));
        return new Enrolled(secret, codes);
    }

    private static String totpField(byte[] secret, int stepsFromNow) {
        return ",\"mfa\":{\"method\":\"totp\",\"code\":\"" + Totp.codeFor(secret, Totp.stepAt(System.currentTimeMillis() / 1000) + stepsFromNow) + "\"}";
    }

    @Test
    void anAccountWithAnAuthenticatorAppMustTypeACodeAndAWrongOneChangesNothing() {
        // Enrol, then sign in again: a session that came through the second factor, like a real one.
        String enrolToken = api.token("alice");
        Enrolled enrolled = enrol(enrolToken);
        MvcResult first = api.loginResult("alice", Api.PASSWORD);
        String mfaToken = api.body(first).path("mfaToken").asString();
        String token = api.body(api.post("/v1/auth/mfa/verify", null, "{\"mfaToken\":\"" + mfaToken + "\",\"method\":\"totp\",\"code\":\""
                + Totp.codeFor(enrolled.secret(), Totp.stepAt(System.currentTimeMillis() / 1000)) + "\"}")).path("token").asString();
        V2User alice = flow.keyFor("alice");
        String goodKey = api.authKey("alice", Api.PASSWORD);
        String before = snapshot("alice");
        String stepBefore = one("SELECT last_step FROM user_totp WHERE user_id = (SELECT id FROM users WHERE username = 'alice')");

        // No code at all: a bad request, nothing used up, nothing counted.
        assertEquals(400, api.status(upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), goodKey, ""))));
        assertEquals(0, Integer.parseInt(one("SELECT COUNT(*) FROM auth_exchanges WHERE purpose = 'UPGRADE' AND consumed_at IS NOT NULL")));
        // A wrong code: refused and counted as a failed second factor.
        MvcResult wrong = upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), goodKey,
                ",\"mfa\":{\"method\":\"totp\",\"code\":\"000000\"}"));
        assertEquals(401, api.status(wrong));
        assertEquals(INVALID, api.text(wrong));
        assertEquals("1", failures("alice"));
        assertEquals("1", one("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'MFA_FAILED'"));
        // An unknown method is a wrong code too.
        assertEquals(401, api.status(upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), goodKey,
                ",\"mfa\":{\"method\":\"sms\",\"code\":\"123456\"}"))));
        assertEquals(before, snapshot("alice"), "the account is exactly as it was");
        assertEquals(stepBefore, one("SELECT last_step FROM user_totp WHERE user_id = (SELECT id FROM users WHERE username = 'alice')"),
                "a refused code does not move the authenticator forward");

        // The right code: the next step's (this step was used for the sign-in above, and a step is accepted only once).
        String code = totpField(enrolled.secret(), 1);
        MvcResult ok = upgrade(token, V2Flow.upgradeBody(alice, flow.beginUpgrade(token), goodKey, code));
        assertEquals(200, api.status(ok), api.text(ok));
        assertEquals("V2_PENDING", one("SELECT auth_scheme FROM users WHERE username = 'alice'"));
        assertNotEquals(stepBefore, one("SELECT last_step FROM user_totp WHERE user_id = (SELECT id FROM users WHERE username = 'alice')"));
    }

    @Test
    void aRecoveryCodeWorksInsteadOfAnAuthenticatorCodeAndIsUsedUp() {
        String enrolToken = api.token("alice");
        Enrolled enrolled = enrol(enrolToken);
        String code = enrolled.recoveryCodes().getFirst();
        V2User alice = flow.keyFor("alice");
        String goodKey = api.authKey("alice", Api.PASSWORD);
        MvcResult ok = upgrade(enrolToken, V2Flow.upgradeBody(alice, flow.beginUpgrade(enrolToken), goodKey,
                ",\"mfa\":{\"method\":\"recovery\",\"code\":\"" + code + "\"}"));
        assertEquals(200, api.status(ok), api.text(ok));
        assertEquals("9", one("SELECT COUNT(*) FROM recovery_codes WHERE used_at IS NULL AND user_id = (SELECT id FROM users WHERE username = 'alice')"));
    }

    // ------------------------------------------------------------------ the administrator's list

    @Test
    void theAdminListShowsEachAccountsSchemeAndCanBeFilteredToWhoIsStillOnV1() {
        api.account("carol", "user");
        api.account("dave", "user");
        flow.moveToV2("carol");
        flow.moveToV2Active("dave", 1);
        String rootToken = api.token("root");

        JsonNode all = api.body(api.get("/v1/admin/users", rootToken));
        java.util.Map<String, String> schemes = new java.util.TreeMap<>();
        all.path("users").forEach(u -> schemes.put(u.path("username").asString(), u.path("authScheme").asString()));
        assertEquals("{alice=V1, carol=V2_PENDING, dave=V2, root=V1}", schemes.toString());

        List<String> v1 = new ArrayList<>();
        api.body(api.get("/v1/admin/users?authScheme=V1", rootToken)).path("users").forEach(u -> v1.add(u.path("username").asString()));
        assertEquals(List.of("alice", "root"), v1, "who is left to move before the v1 login is switched off");
        List<String> pending = new ArrayList<>();
        api.body(api.get("/v1/admin/users?authScheme=V2_PENDING", rootToken)).path("users").forEach(u -> pending.add(u.path("username").asString()));
        assertEquals(List.of("carol"), pending);
        List<String> done = new ArrayList<>();
        api.body(api.get("/v1/admin/users?authScheme=V2", rootToken)).path("users").forEach(u -> done.add(u.path("username").asString()));
        assertEquals(List.of("dave"), done);
        assertEquals(400, api.status(api.get("/v1/admin/users?authScheme=V3", rootToken)));
        assertEquals(400, api.status(api.get("/v1/admin/users?authScheme=v1", rootToken)));
    }

    @Test
    void onlyAnAdministratorMayListWhoIsOnV1() {
        String aliceToken = api.token("alice");
        assertEquals(403, api.status(api.get("/v1/admin/users?authScheme=V1", aliceToken)));
        assertEquals(401, api.status(api.get("/v1/admin/users?authScheme=V1", null)));
    }

    @Test
    void theAdminListDoesNotLeakTheKeyOrTheHash() {
        flow.moveToV2("alice");
        String body = api.text(api.get("/v1/admin/users", api.token("root")));
        assertFalse(body.contains("sig_public_key") || body.contains("authHash") || body.contains("argon2id"));
        assertFalse(body.toLowerCase().contains(V2Flow.HEX.formatHex(flow.keyFor("alice").publicKey())));
        assertTrue(body.contains("\"authScheme\""));
    }
}
