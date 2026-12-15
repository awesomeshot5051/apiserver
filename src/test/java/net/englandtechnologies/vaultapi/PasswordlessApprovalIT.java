package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.sessionBinding.TestDpop;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.SoftPasskey;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The approval step of a sign-in with a passkey alone: the code the app shows has to be typed in the browser, a wrong or reused or
 * expired code reveals nothing, tries are limited per ceremony, and the account is shown and confirmed before the app gets a session.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = {"vault.webauthn.rp-id=localhost", "vault.webauthn.origin=https://localhost"})
class PasswordlessApprovalIT extends IntegrationTest {

    private static final String ORIGIN = "https://localhost";

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    SoftPasskey passkey;
    String sessionsBefore;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("bob", "user");
        String token = api.token("bob");
        passkey = new SoftPasskey("localhost", ORIGIN);
        MvcResult begin = api.post("/v1/account/mfa/passkeys/begin", token,
                "{\"currentAuthKey\":\"" + api.authKey("bob", Api.PASSWORD) + "\",\"name\":\"Laptop\"}");
        String id = api.body(begin).path("ceremonyId").asString();
        JsonNode pk = api.body(api.get("/v1/web/passkey/" + id + "/options", null)).path("options").path("publicKey");
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + id + "/finish", null,
                passkey.register(pk.path("challenge").asString(), pk.path("user").path("id").asString()))));
        api.post("/v1/account/mfa/passkeys/poll", token, "{\"ceremonyId\":\"" + id + "\"}");
        sessionsBefore = count("SELECT COUNT(*) FROM sessions");
        TestDatabase.execute("INSERT INTO system_settings (setting_key, setting_value, updated_at) VALUES ('passkey.login_allowed', 'true', NOW(3))",
                "UPDATE users SET passkey_login = 1 WHERE username = 'bob'");
    }

    private record Start(String id, String pollToken, String code) {
        String codeBody(String typed) {
            return "{\"code\":\"" + typed + "\"}";
        }

        String pollBody() {
            return "{\"ceremonyId\":\"" + id + "\",\"pollToken\":\"" + pollToken + "\"}";
        }
    }

    private Start start() {
        return start(api);
    }

    private Start start(Api from) {
        MvcResult r = from.post("/v1/auth/passkey/start", null, null);
        assertEquals(200, from.status(r), from.text(r));
        return new Start(from.body(r).path("ceremonyId").asString(), from.body(r).path("pollToken").asString(), from.body(r).path("userCode").asString());
    }

    private MvcResult code(Start s, String typed) {
        return api.post("/v1/web/passkey/" + s.id() + "/code", null, s.codeBody(typed));
    }

    private String wrongCode(Start s) {
        return s.code().startsWith("A") ? "BBBBBBBB" : "AAAAAAAA";
    }

    /** The challenge the server stored for the ceremony, read from the database (as the browser could only after the code). */
    private String storedChallenge(Start s) {
        String json = count("SELECT request_json FROM webauthn_ceremonies WHERE id_hash = " + idHash(s));
        return api.json(json).path("publicKeyCredentialRequestOptions").path("challenge").asString();
    }

    private MvcResult finish(Start s, String challenge) {
        return api.post("/v1/web/passkey/" + s.id() + "/finish", null, passkey.assertion(challenge));
    }

    /** The SQL for the ceremony's primary key (only the hash of its id is stored). */
    private static String idHash(Start s) {
        return "UNHEX(SHA2('" + s.id() + "', 256))";
    }

    private static String count(String sql) {
        return TestDatabase.query(sql).getFirst();
    }

    // ------------------------------------------------------------------ the code

    @Test
    void theCodeIsEightCharactersFromTheUnambiguousAlphabetAndOnlyAKeyedHashIsStored() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 100; i++) {
            Start s = start();
            assertTrue(s.code().matches("[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{8}"), s.code());
            seen.add(s.code());
        }
        assertTrue(seen.size() > 95, "the codes are random");
        String stored = count("SELECT HEX(user_code_hash) FROM webauthn_ceremonies ORDER BY created_at DESC LIMIT 1");
        assertEquals(64, stored.length());
        assertFalse(stored.equalsIgnoreCase(TestDpop.b64(new byte[0])));
        Start last = start();
        String plainSha = java.util.HexFormat.of().formatHex(TestDpop.sha256(last.code().getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        assertNotEquals(plainSha, count("SELECT LOWER(HEX(user_code_hash)) FROM webauthn_ceremonies ORDER BY created_at DESC LIMIT 1"),
                "a plain hash of a 40 bit code could be searched; the stored one is keyed");
    }

    @Test
    void withoutTheCodeNeitherTheOptionsNorTheFinishAreGivenAndTheAppGetsNothing() {
        Start s = start();
        assertEquals(400, api.status(api.get("/v1/web/passkey/" + s.id() + "/options", null)));
        MvcResult finished = finish(s, storedChallenge(s));
        assertEquals(400, api.status(finished), "a perfectly good assertion is refused until the code was typed");
        assertEquals("PENDING", api.body(api.post("/v1/auth/passkey/poll", null, s.pollBody())).path("status").asString());
        assertEquals(sessionsBefore, count("SELECT COUNT(*) FROM sessions"), "no session was made");
    }

    @Test
    void aWrongCodeIsTheSameAnswerAsAMadeUpCeremonyAndOpensNothing() {
        Start s = start();
        MvcResult wrong = code(s, wrongCode(s));
        MvcResult madeUp = api.post("/v1/web/passkey/" + "A".repeat(43) + "/code", null, "{\"code\":\"AAAAAAAA\"}");
        assertEquals(400, api.status(wrong));
        assertEquals(api.text(madeUp), api.text(wrong), "nothing tells a wrong code from a ceremony that does not exist");
        assertEquals(400, api.status(api.get("/v1/web/passkey/" + s.id() + "/options", null)));
        assertEquals("1", count("SELECT code_attempts FROM webauthn_ceremonies WHERE id_hash = " + idHash(s)));
        assertEquals("0", count("SELECT code_verified FROM webauthn_ceremonies WHERE id_hash = " + idHash(s)));
        for (String malformed : new String[]{"", "short", "ABCDEFG0", "ÉÉÉÉÉÉÉÉ", "A".repeat(80)}) {
            assertEquals(400, api.status(code(s, malformed)), malformed);
        }
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + s.id() + "/code", null, "{}")));
    }

    @Test
    void theRightCodeTypedInAnyCaseWithAHyphenOpensTheCeremony() {
        Start s = start();
        String typed = (s.code().substring(0, 4) + "-" + s.code().substring(4)).toLowerCase();
        assertEquals(200, api.status(code(s, typed)));
        assertEquals(200, api.status(api.get("/v1/web/passkey/" + s.id() + "/options", null)));
    }

    @Test
    void aCodeBelongsToItsOwnCeremony() {
        Start first = start();
        Start second = start();
        assertEquals(400, api.status(code(first, second.code())));
        assertEquals(200, api.status(code(second, second.code())));
    }

    @Test
    void afterFiveWrongCodesTheCeremonyIsOverEvenForTheRightCode() {
        Start s = start();
        for (int i = 0; i < 5; i++) {
            assertEquals(400, api.status(code(s, wrongCode(s))), "try " + (i + 1));
        }
        assertEquals(400, api.status(code(s, s.code())), "the right code is too late");
        assertEquals(400, api.status(api.get("/v1/web/passkey/" + s.id() + "/options", null)));
        assertEquals(401, api.status(api.post("/v1/auth/passkey/poll", null, s.pollBody())), "the app is told, the same way as for a failed passkey");
    }

    @Test
    void fourWrongCodesDoNotSpendTheCeremony() {
        Start s = start();
        for (int i = 0; i < 4; i++) {
            assertEquals(400, api.status(code(s, wrongCode(s))));
        }
        assertEquals(200, api.status(code(s, s.code())));
    }

    @Test
    void anExpiredCeremonyTakesItsCodeWithIt() {
        Start s = start();
        TestDatabase.execute("UPDATE webauthn_ceremonies SET expires_at = NOW(3) - INTERVAL 1 SECOND");
        assertEquals(400, api.status(code(s, s.code())));
        assertEquals(400, api.status(api.get("/v1/web/passkey/" + s.id() + "/details", null)));
    }

    @Test
    void aCodeWorksOnce() {
        Start s = start();
        assertEquals(200, api.status(code(s, s.code())));
        assertEquals(400, api.status(code(s, s.code())), "typed again before the passkey step");
        String challenge = api.body(api.get("/v1/web/passkey/" + s.id() + "/options", null)).path("options").path("publicKey").path("challenge").asString();
        assertEquals(200, api.status(finish(s, challenge)));
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + s.id() + "/confirm", null, null)));
        assertEquals(200, api.status(api.post("/v1/auth/passkey/poll", null, s.pollBody())));
        assertEquals(400, api.status(code(s, s.code())), "and after the sign-in is over");
    }

    // ------------------------------------------------------------------ the account is confirmed before the app gets the session

    @Test
    void thePasskeyStepShowsTheAccountAndTheAppGetsNothingUntilTheApproverConfirms() {
        Start s = start();
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + s.id() + "/confirm", null, null)), "nothing to confirm yet");
        assertEquals(200, api.status(code(s, s.code())));
        String challenge = api.body(api.get("/v1/web/passkey/" + s.id() + "/options", null)).path("options").path("publicKey").path("challenge").asString();

        MvcResult finished = finish(s, challenge);

        assertEquals(200, api.status(finished), api.text(finished));
        assertTrue(api.body(finished).path("confirm").asBoolean());
        assertEquals("bob", api.body(finished).path("username").asString());
        assertEquals("PENDING", api.body(api.post("/v1/auth/passkey/poll", null, s.pollBody())).path("status").asString(),
                "the passkey was accepted but the approver has not confirmed");
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + s.id() + "/confirm", null, null)));
        MvcResult done = api.post("/v1/auth/passkey/poll", null, s.pollBody());
        assertEquals(200, api.status(done));
        assertEquals("bob", api.body(done).path("user").path("username").asString());
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + s.id() + "/confirm", null, null)), "confirming twice");
    }

    @Test
    void theRightKeyAndTheRightCodeTogetherGiveASessionBoundToThatKey() {
        TestDpop key = new TestDpop();
        MvcResult started = key.send(api, "POST", "/v1/auth/passkey/start", null, null);
        Start s = new Start(api.body(started).path("ceremonyId").asString(), api.body(started).path("pollToken").asString(), api.body(started).path("userCode").asString());
        assertEquals(200, api.status(code(s, s.code())));
        String challenge = api.body(api.get("/v1/web/passkey/" + s.id() + "/options", null)).path("options").path("publicKey").path("challenge").asString();
        assertEquals(200, api.status(finish(s, challenge)));
        api.post("/v1/web/passkey/" + s.id() + "/confirm", null, null);

        MvcResult done = key.send(api, "POST", "/v1/auth/passkey/poll", null, s.pollBody());

        assertEquals(200, api.status(done), api.text(done));
        String token = api.body(done).path("token").asString();
        assertEquals(key.thumbprint(), count("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
    }

    // ------------------------------------------------------------------ the cross-device attacker

    @Test
    void anAttackerWhoStartsTheSignInCannotGetItApprovedWithoutTheirCodeBeingTyped() {
        Api attacker = new Api(mvc, accounts, hasher).from("203.0.113.50");
        TestDpop attackerKey = new TestDpop();
        MvcResult started = attackerKey.send(attacker, "POST", "/v1/auth/passkey/start", null, null);
        Start s = new Start(attacker.body(started).path("ceremonyId").asString(), attacker.body(started).path("pollToken").asString(),
                attacker.body(started).path("userCode").asString());

        // bob clicks the link, sees the prompt, and tries to continue without a code, or with a guess: nothing opens.
        assertEquals(400, api.status(api.get("/v1/web/passkey/" + s.id() + "/options", null)));
        assertEquals(400, api.status(finish(s, storedChallenge(s))));
        assertEquals(400, api.status(code(s, wrongCode(s))));
        assertEquals("PENDING", attacker.body(attackerKey.send(attacker, "POST", "/v1/auth/passkey/poll", null, s.pollBody())).path("status").asString());
        assertEquals(sessionsBefore, count("SELECT COUNT(*) FROM sessions"), "no session was made");
    }

    // ------------------------------------------------------------------ what the approver sees

    @Test
    void theApprovalPageSaysWhenAndFromWhereAndNeverTheFullAddress() {
        Api far = new Api(mvc, accounts, hasher).from("203.0.113.77");
        Start s = start(far);
        long before = System.currentTimeMillis();
        JsonNode details = api.body(api.get("/v1/web/passkey/" + s.id() + "/details", null));
        assertEquals("PASSKEY_LOGIN", details.path("purpose").asString());
        assertTrue(details.path("codeRequired").asBoolean());
        assertEquals("203.0.113.x", details.path("network").asString());
        assertTrue(details.path("username").isNull() || details.path("username").isMissingNode(), "the account is not known before the passkey");
        assertTrue(Math.abs(details.path("requestedAt").asLong() - before) < 120_000);
        assertFalse(api.text(api.get("/v1/web/passkey/" + s.id() + "/details", null)).contains("203.0.113.77"));
    }

    @Test
    void anAddressThatBelongsToTheProxyIsNotShownAsARegion() {
        Start s = start(); // the test client is 127.0.0.1
        assertTrue(api.body(api.get("/v1/web/passkey/" + s.id() + "/details", null)).path("network").isNull());
        Api privateNet = new Api(mvc, accounts, hasher).from("10.4.5.6");
        Start p = start(privateNet);
        assertTrue(api.body(api.get("/v1/web/passkey/" + p.id() + "/details", null)).path("network").isNull());
    }

    @Test
    void aSecondStepCeremonyNamesTheAccountAndNeedsNoCode() {
        TestDatabase.execute("UPDATE users SET passkey_login = 0 WHERE username = 'bob'");
        JsonNode first = api.body(api.loginResult("bob", Api.PASSWORD));
        String mfaToken = first.path("mfaToken").asString();
        String id = api.body(api.post("/v1/auth/mfa/passkey/start", null, "{\"mfaToken\":\"" + mfaToken + "\"}")).path("ceremonyId").asString();
        JsonNode details = api.body(api.get("/v1/web/passkey/" + id + "/details", null));
        assertEquals("LOGIN", details.path("purpose").asString());
        assertFalse(details.path("codeRequired").asBoolean());
        assertEquals("bob", details.path("username").asString());
        assertEquals(200, api.status(api.get("/v1/web/passkey/" + id + "/options", null)));
    }

    @Test
    void aMadeUpOrExpiredCeremonyHasNoDetails() {
        assertEquals(400, api.status(api.get("/v1/web/passkey/" + "A".repeat(43) + "/details", null)));
        assertEquals(400, api.status(api.get("/v1/web/passkey/nope/details", null)));
    }
}
