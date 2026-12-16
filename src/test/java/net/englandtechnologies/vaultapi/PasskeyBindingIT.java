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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * How sign-in with a passkey behaves once sessions are bound to an install key (docs/LOGIN_V2_PLAN.md section 6.4 and the notes in
 * docs/API.md): the second step after a password, and a sign-in with a passkey alone. The passkey ceremony runs in the person's
 * browser; the app only polls. These tests pin down exactly whose key the session ends up bound to in each case, including the
 * case that binding does not prevent (a person approving a sign-in somebody else started, and typing the code the attacker's app shows).
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = {"vault.webauthn.rp-id=localhost", "vault.webauthn.origin=https://localhost"})
class PasskeyBindingIT extends IntegrationTest {

    private static final String ORIGIN = "https://localhost";

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    SoftPasskey passkey;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("bob", "user");
        passkey = addPasskey(api.token("bob"));
    }

    private SoftPasskey addPasskey(String token) {
        SoftPasskey soft = new SoftPasskey("localhost", ORIGIN);
        MvcResult begin = api.post("/v1/account/mfa/passkeys/begin", token,
                "{\"currentAuthKey\":\"" + api.authKey("bob", Api.PASSWORD) + "\",\"name\":\"Test laptop\"}");
        String id = api.body(begin).path("ceremonyId").asString();
        JsonNode pk = api.body(api.get("/v1/web/passkey/" + id + "/options", null)).path("options").path("publicKey");
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + id + "/finish", null,
                soft.register(pk.path("challenge").asString(), pk.path("user").path("id").asString()))));
        assertEquals("DONE", api.body(api.post("/v1/account/mfa/passkeys/poll", token, "{\"ceremonyId\":\"" + id + "\"}")).path("status").asString());
        return soft;
    }

    private static String loginBody(String authKey) {
        return "{\"username\":\"bob\",\"authKey\":\"" + authKey + "\"}";
    }

    private record Ceremony(String mfaToken, String id, String challenge) {
        String pollBody() {
            return "{\"mfaToken\":\"" + mfaToken + "\",\"ceremonyId\":\"" + id + "\"}";
        }
    }

    /** The password step (with the given key's proof, or none) and the start of the passkey step. */
    private Ceremony firstStep(TestDpop firstKey) {
        String body = loginBody(api.authKey("bob", Api.PASSWORD));
        MvcResult first = firstKey == null ? api.post("/v1/auth/login", null, body) : firstKey.send(api, "POST", "/v1/auth/login", null, body);
        String mfaToken = api.body(first).path("mfaToken").asString();
        assertTrue(!mfaToken.isEmpty(), api.text(first));
        String id = api.body(api.post("/v1/auth/mfa/passkey/start", null, "{\"mfaToken\":\"" + mfaToken + "\"}")).path("ceremonyId").asString();
        String challenge = api.body(api.get("/v1/web/passkey/" + id + "/options", null)).path("options").path("publicKey").path("challenge").asString();
        return new Ceremony(mfaToken, id, challenge);
    }

    private void browserApproves(Ceremony c) {
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + c.id() + "/finish", null, passkey.assertion(c.challenge()))));
    }

    private static String count(String sql) {
        return TestDatabase.query(sql).getFirst();
    }

    // ------------------------------------------------------------------ the passkey as the second step after a password

    @Test
    void theSessionIsBoundToTheKeyThatDidThePasswordStepWhenTheSameKeyPolls() {
        TestDpop key = new TestDpop();
        Ceremony c = firstStep(key);
        assertEquals(key.thumbprint(), count("SELECT install_id FROM mfa_challenges"), "the first step stored its key");
        browserApproves(c);

        MvcResult done = key.send(api, "POST", "/v1/auth/mfa/passkey/poll", null, c.pollBody());

        assertEquals(200, api.status(done), api.text(done));
        String token = api.body(done).path("token").asString();
        assertEquals(key.thumbprint(), count("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
        assertEquals(200, api.status(key.send(api, "POST", "/v1/auth/keepalive", token, null)));
        assertEquals(401, api.status(api.post("/v1/auth/keepalive", token, null)), "a bound session does not work as a bearer token");
        assertEquals(401, api.status(new TestDpop().nonce(key.nonce()).send(api, "POST", "/v1/auth/keepalive", token, null)), "nor with another key");
    }

    @Test
    void aPollWithAnotherKeyOrNoKeyIsTheUniformRefusalCountsNothingAndLeavesTheCeremonyForTheRightKey() {
        TestDpop key = new TestDpop();
        Ceremony c = firstStep(key);
        browserApproves(c);

        MvcResult other = new TestDpop().nonce(key.nonce()).send(api, "POST", "/v1/auth/mfa/passkey/poll", null, c.pollBody());
        MvcResult none = api.post("/v1/auth/mfa/passkey/poll", null, c.pollBody());

        for (MvcResult refused : new MvcResult[]{other, none}) {
            assertEquals(401, api.status(refused));
            assertEquals("invalid_credentials", api.body(refused).path("error").asString());
        }
        assertEquals("0", count("SELECT failed_attempts FROM users WHERE username = 'bob'"), "a wrong key is not a wrong second factor");
        assertEquals("0", count("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'MFA_FAILED'"));
        assertEquals(200, api.status(key.send(api, "POST", "/v1/auth/mfa/passkey/poll", null, c.pollBody())), "the right key still gets its session");
    }

    @Test
    void aPasswordStepWithNoKeyIsBoundByTheKeyOfTheSecondStep() {
        Ceremony c = firstStep(null);
        assertEquals("NULL", count("SELECT IFNULL(install_id, 'NULL') FROM mfa_challenges"));
        browserApproves(c);
        TestDpop key = new TestDpop();

        MvcResult done = key.send(api, "POST", "/v1/auth/mfa/passkey/poll", null, c.pollBody());

        assertEquals(200, api.status(done), api.text(done));
        String token = api.body(done).path("token").asString();
        assertEquals(key.thumbprint(), count("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
    }

    // ------------------------------------------------------------------ the passkey alone

    private void allowPasswordless() {
        TestDatabase.execute("INSERT INTO system_settings (setting_key, setting_value, updated_at) VALUES ('passkey.login_allowed', 'true', NOW(3))",
                "UPDATE users SET passkey_login = 1 WHERE username = 'bob'");
    }

    private record Passwordless(String id, String pollToken, String userCode) {
        String pollBody() {
            return "{\"ceremonyId\":\"" + id + "\",\"pollToken\":\"" + pollToken + "\"}";
        }
    }

    private Passwordless startPasswordless(TestDpop starter) {
        MvcResult start = starter == null ? api.post("/v1/auth/passkey/start", null, null)
                : starter.send(api, "POST", "/v1/auth/passkey/start", null, null);
        assertEquals(200, api.status(start), api.text(start));
        return new Passwordless(api.body(start).path("ceremonyId").asString(), api.body(start).path("pollToken").asString(),
                api.body(start).path("userCode").asString());
    }

    /** The approver's side in the browser: the code, the passkey, and the confirmation of the account. */
    private void approve(Passwordless p) {
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + p.id() + "/code", null, "{\"code\":\"" + p.userCode() + "\"}")));
        String challenge = api.body(api.get("/v1/web/passkey/" + p.id() + "/options", null)).path("options").path("publicKey").path("challenge").asString();
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + p.id() + "/finish", null, passkey.assertion(challenge))));
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + p.id() + "/confirm", null, null)));
    }

    @Test
    void aPasskeyAloneSignsInAndTheSessionIsBoundToTheKeyOfThePollRequest() {
        allowPasswordless();
        TestDpop key = new TestDpop();
        Passwordless p = startPasswordless(key);
        approve(p);

        MvcResult done = key.send(api, "POST", "/v1/auth/passkey/poll", null, p.pollBody());

        assertEquals(200, api.status(done), api.text(done));
        String token = api.body(done).path("token").asString();
        assertEquals(key.thumbprint(), count("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
        assertEquals(200, api.status(key.send(api, "POST", "/v1/auth/keepalive", token, null)));
        assertEquals(401, api.status(api.post("/v1/auth/keepalive", token, null)));
        assertEquals(401, api.status(key.send(api, "POST", "/v1/auth/passkey/poll", null, p.pollBody())), "the ceremony is used up");
    }

    /**
     * The case binding does NOT prevent, written down as a test so nobody believes it does: the sign-in is claimed by whoever holds
     * the poll token, whichever key it presents, and the session is bound to that key. An attacker who starts a sign-in with their own
     * key and gets the person to approve the passkey prompt in the browser ends up with the person's session, bound to the attacker's
     * key. What stops it is the person recognising a prompt they did not start; the server cannot see that.
     */
    @Test
    void anAttackerWhoStartedThePasswordlessSignInWithTheirOwnKeyGetsTheApproversSessionBoundToTheAttackersKey() {
        allowPasswordless();
        TestDpop attacker = new TestDpop();
        Passwordless started = startPasswordless(attacker);
        // The person (bob) is tricked into typing the attacker's code and completing the ceremony in their own browser.
        approve(started);

        MvcResult stolen = attacker.send(api, "POST", "/v1/auth/passkey/poll", null, started.pollBody());

        assertEquals(200, api.status(stolen), api.text(stolen));
        String token = api.body(stolen).path("token").asString();
        assertEquals("bob", api.body(stolen).path("user").path("username").asString(), "the session is bob's");
        assertEquals(attacker.thumbprint(), count("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
        assertNotEquals(new TestDpop().thumbprint(), attacker.thumbprint());
    }

    @Test
    void theStartIsNotTiedToAKeySoAnotherKeyMayPollIt() {
        allowPasswordless();
        TestDpop starter = new TestDpop();
        Passwordless p = startPasswordless(starter);
        approve(p);
        TestDpop poller = new TestDpop().nonce(starter.nonce());

        MvcResult done = poller.send(api, "POST", "/v1/auth/passkey/poll", null, p.pollBody());

        assertEquals(200, api.status(done), "the poll token alone claims the sign-in; a thief of the poll token chooses the key");
        String token = api.body(done).path("token").asString();
        assertEquals(poller.thumbprint(), count("SELECT install_id FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
    }

    @Test
    void aPasswordlessSignInWithoutAProofIsAnUnboundSessionByDefault() {
        allowPasswordless();
        Passwordless p = startPasswordless(null);
        approve(p);
        MvcResult done = api.post("/v1/auth/passkey/poll", null, p.pollBody());
        assertEquals(200, api.status(done), api.text(done));
        String token = api.body(done).path("token").asString();
        assertEquals("NULL", count("SELECT IFNULL(install_id, 'NULL') FROM sessions WHERE token_hash = UNHEX(SHA2('" + token + "', 256))"));
    }
}
