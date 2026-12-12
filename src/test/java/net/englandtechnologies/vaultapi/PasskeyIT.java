package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Passkeys as a second factor. A {@link SoftPasskey} plays the part of the person's authenticator and the
 * browser: it answers the same options the real web page would pass to navigator.credentials, and the
 * server verifies the answers with the real WebAuthn library.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = {"vault.webauthn.rp-id=localhost", "vault.webauthn.origin=https://localhost"})
class PasskeyIT extends IntegrationTest {

    private static final String ORIGIN = "https://localhost";

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    String bobToken;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("bob", "user");
        bobToken = api.token("bob");
    }

    private String key(String user) {
        return api.authKey(user, Api.PASSWORD);
    }

    private static String idOf(String url) {
        return url.substring(url.lastIndexOf('/') + 1);
    }

    /** Adds the passkey to bob through the whole ceremony and returns it. */
    private SoftPasskey addPasskey() {
        SoftPasskey passkey = new SoftPasskey("localhost", ORIGIN);
        MvcResult begin = api.post("/v1/account/mfa/passkeys/begin", bobToken,
                "{\"currentAuthKey\":\"" + key("bob") + "\",\"name\":\"Test laptop\"}");
        assertEquals(200, api.status(begin), api.text(begin));
        String id = api.body(begin).path("ceremonyId").asString();

        JsonNode options = api.body(api.get("/v1/web/passkey/" + id + "/options", null));
        assertEquals("REGISTER", options.path("purpose").asString());
        JsonNode pk = options.path("options").path("publicKey");
        assertEquals("localhost", pk.path("rp").path("id").asString());

        MvcResult finish = api.post("/v1/web/passkey/" + id + "/finish", null,
                passkey.register(pk.path("challenge").asString(), pk.path("user").path("id").asString()));
        assertEquals(200, api.status(finish), api.text(finish));

        MvcResult poll = api.post("/v1/account/mfa/passkeys/poll", bobToken, "{\"ceremonyId\":\"" + id + "\"}");
        assertEquals("DONE", api.body(poll).path("status").asString(), api.text(poll));
        return passkey;
    }

    private record Ceremony(String mfaToken, String id, JsonNode publicKey) {
    }

    /** Password step, then the start of the passkey step, up to the point where the browser has the options. */
    private Ceremony startPasskeySignIn() {
        JsonNode first = api.body(api.loginResult("bob", Api.PASSWORD));
        assertTrue(first.path("mfaRequired").asBoolean(), first.toString());
        String mfaToken = first.path("mfaToken").asString();
        MvcResult start = api.post("/v1/auth/mfa/passkey/start", null, "{\"mfaToken\":\"" + mfaToken + "\"}");
        assertEquals(200, api.status(start), api.text(start));
        String id = api.body(start).path("ceremonyId").asString();
        JsonNode options = api.body(api.get("/v1/web/passkey/" + id + "/options", null));
        assertEquals("LOGIN", options.path("purpose").asString());
        return new Ceremony(mfaToken, id, options.path("options").path("publicKey"));
    }

    private MvcResult poll(Ceremony c) {
        return api.post("/v1/auth/mfa/passkey/poll", null, "{\"mfaToken\":\"" + c.mfaToken() + "\",\"ceremonyId\":\"" + c.id() + "\"}");
    }

    // ------------------------------------------------------------------ registering

    @Test
    void aPasskeyIsAvailableAndRegistrationNeedsThePassword() {
        assertTrue(api.body(api.get("/v1/account/security", bobToken)).path("passkeysAvailable").asBoolean());
        assertEquals(401, api.status(api.post("/v1/account/mfa/passkeys/begin", bobToken,
                "{\"currentAuthKey\":\"" + "A".repeat(43) + "\",\"name\":\"x\"}")));
    }

    @Test
    void registeringAddsAPasskeyAndHandsOutRecoveryCodesBecauseItIsTheFirstFactor() {
        MvcResult begin = api.post("/v1/account/mfa/passkeys/begin", bobToken,
                "{\"currentAuthKey\":\"" + key("bob") + "\",\"name\":\"Phone\"}");
        String id = api.body(begin).path("ceremonyId").asString();
        assertEquals("https://localhost/v1/web/passkey/" + id, api.body(begin).path("url").asString());

        MvcResult early = api.post("/v1/account/mfa/passkeys/poll", bobToken, "{\"ceremonyId\":\"" + id + "\"}");
        assertEquals("PENDING", api.body(early).path("status").asString());

        SoftPasskey passkey = new SoftPasskey("localhost", ORIGIN);
        JsonNode pk = api.body(api.get("/v1/web/passkey/" + id + "/options", null)).path("options").path("publicKey");
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + id + "/finish", null,
                passkey.register(pk.path("challenge").asString(), pk.path("user").path("id").asString()))));

        JsonNode done = api.body(api.post("/v1/account/mfa/passkeys/poll", bobToken, "{\"ceremonyId\":\"" + id + "\"}"));
        assertEquals("DONE", done.path("status").asString());
        assertEquals("Phone", done.path("passkey").path("name").asString());
        assertEquals(10, done.path("recoveryCodes").size());

        JsonNode status = api.body(api.get("/v1/account/security", bobToken));
        assertEquals(1, status.path("passkeys").size());
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM passkeys").getFirst());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM webauthn_ceremonies").getFirst(), "the ceremony is cleaned up");
    }

    @Test
    void aSecondPasskeyDoesNotHandOutRecoveryCodesAgain() {
        addPasskey();
        SoftPasskey second = new SoftPasskey("localhost", ORIGIN);
        String id = api.body(api.post("/v1/account/mfa/passkeys/begin", bobToken,
                "{\"currentAuthKey\":\"" + key("bob") + "\",\"name\":\"Key\"}")).path("ceremonyId").asString();
        JsonNode pk = api.body(api.get("/v1/web/passkey/" + id + "/options", null)).path("options").path("publicKey");
        assertEquals(1, pk.path("excludeCredentials").size(), "the first passkey is excluded so it is not registered twice");
        api.post("/v1/web/passkey/" + id + "/finish", null, second.register(pk.path("challenge").asString(), pk.path("user").path("id").asString()));
        JsonNode done = api.body(api.post("/v1/account/mfa/passkeys/poll", bobToken, "{\"ceremonyId\":\"" + id + "\"}"));
        assertEquals(0, done.path("recoveryCodes").size());
    }

    @Test
    void aRegistrationFromAnotherWebsiteIsRefused() {
        String id = api.body(api.post("/v1/account/mfa/passkeys/begin", bobToken,
                "{\"currentAuthKey\":\"" + key("bob") + "\",\"name\":\"Phish\"}")).path("ceremonyId").asString();
        JsonNode pk = api.body(api.get("/v1/web/passkey/" + id + "/options", null)).path("options").path("publicKey");
        SoftPasskey passkey = new SoftPasskey("localhost", ORIGIN);
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + id + "/finish", null,
                passkey.register(pk.path("challenge").asString(), pk.path("user").path("id").asString(), "https://evil.example"))));
        assertEquals("FAILED", api.body(api.post("/v1/account/mfa/passkeys/poll", bobToken, "{\"ceremonyId\":\"" + id + "\"}")).path("status").asString());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM passkeys").getFirst());
    }

    @Test
    void aCeremonyFinishesOnlyOnce() {
        String id = api.body(api.post("/v1/account/mfa/passkeys/begin", bobToken,
                "{\"currentAuthKey\":\"" + key("bob") + "\",\"name\":\"Once\"}")).path("ceremonyId").asString();
        JsonNode pk = api.body(api.get("/v1/web/passkey/" + id + "/options", null)).path("options").path("publicKey");
        SoftPasskey passkey = new SoftPasskey("localhost", ORIGIN);
        String answer = passkey.register(pk.path("challenge").asString(), pk.path("user").path("id").asString());
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + id + "/finish", null, answer)));
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + id + "/finish", null, answer)), "replay");
        assertEquals(400, api.status(api.get("/v1/web/passkey/" + id + "/options", null)), "no more options once finished");
    }

    @Test
    void aCeremonyThatExpiredCannotBeUsed() {
        String id = api.body(api.post("/v1/account/mfa/passkeys/begin", bobToken,
                "{\"currentAuthKey\":\"" + key("bob") + "\",\"name\":\"Late\"}")).path("ceremonyId").asString();
        TestDatabase.execute("UPDATE webauthn_ceremonies SET expires_at = NOW(3) - INTERVAL 1 SECOND");
        assertEquals(400, api.status(api.get("/v1/web/passkey/" + id + "/options", null)));
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + id + "/finish", null, "{}")));
    }

    @Test
    void aMadeUpCeremonyIdIsABadRequest() {
        assertEquals(400, api.status(api.get("/v1/web/passkey/" + "A".repeat(43) + "/options", null)));
        assertEquals(400, api.status(api.get("/v1/web/passkey/nope/options", null)));
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + "A".repeat(43) + "/finish", null, "{}")));
    }

    @Test
    void anotherUserCannotPollMyRegistration() {
        api.account("eve", "user");
        String id = api.body(api.post("/v1/account/mfa/passkeys/begin", bobToken,
                "{\"currentAuthKey\":\"" + key("bob") + "\",\"name\":\"Mine\"}")).path("ceremonyId").asString();
        assertEquals(400, api.status(api.post("/v1/account/mfa/passkeys/poll", api.token("eve"), "{\"ceremonyId\":\"" + id + "\"}")));
    }

    // ------------------------------------------------------------------ signing in

    @Test
    void aPasskeyCompletesTheSignInAndTheSessionGoesToTheAppNotTheBrowser() {
        SoftPasskey passkey = addPasskey();
        Ceremony c = startPasskeySignIn();
        assertEquals("[\"passkey\",\"recovery\"]", api.body(api.loginResult("bob", Api.PASSWORD)).path("methods").toString());

        assertEquals("PENDING", api.body(poll(c)).path("status").asString());
        MvcResult finish = api.post("/v1/web/passkey/" + c.id() + "/finish", null, passkey.assertion(c.publicKey().path("challenge").asString()));
        assertEquals(200, api.status(finish), api.text(finish));
        assertFalse(api.text(finish).contains("token"), "the browser never receives a session");

        MvcResult done = poll(c);
        assertEquals(200, api.status(done), api.text(done));
        String token = api.body(done).path("token").asString();
        assertFalse(token.isEmpty());
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", token, null)));
        assertEquals("1", TestDatabase.query("SELECT sign_count FROM passkeys").getFirst(), "the counter is remembered");
        assertEquals(401, api.status(poll(c)), "the ceremony is used up");
    }

    @Test
    void aSignatureFromSomeoneWithoutThePasskeyIsRefusedAndCountsAsAFailure() {
        SoftPasskey passkey = addPasskey();
        Ceremony c = startPasskeySignIn();
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + c.id() + "/finish", null,
                passkey.assertionSignedByAnotherKey(c.publicKey().path("challenge").asString()))));
        assertEquals(401, api.status(poll(c)));
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM login_attempts WHERE outcome='MFA_FAILED'").getFirst());
        assertEquals("1", TestDatabase.query("SELECT failed_attempts FROM users WHERE username='bob'").getFirst());
    }

    @Test
    void anAssertionFromAnotherWebsiteIsRefused() {
        SoftPasskey passkey = addPasskey();
        Ceremony c = startPasskeySignIn();
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + c.id() + "/finish", null,
                passkey.assertionFromOrigin(c.publicKey().path("challenge").asString(), "https://evil.example"))));
        assertEquals(401, api.status(poll(c)));
    }

    @Test
    void aReplayedAssertionWithAnOldChallengeIsRefused() {
        SoftPasskey passkey = addPasskey();
        Ceremony first = startPasskeySignIn();
        String oldAnswer = passkey.assertion(first.publicKey().path("challenge").asString());
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + first.id() + "/finish", null, oldAnswer)));
        assertEquals(200, api.status(poll(first)));

        Ceremony second = startPasskeySignIn();
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + second.id() + "/finish", null, oldAnswer)),
                "a recorded answer does not work for a new challenge");
    }

    @Test
    void aSignatureCounterThatWentBackwardsMeansACopyAndIsRefused() {
        SoftPasskey passkey = addPasskey();
        Ceremony first = startPasskeySignIn();
        api.post("/v1/web/passkey/" + first.id() + "/finish", null, passkey.assertionWithCounter(first.publicKey().path("challenge").asString(), 5));
        assertEquals(200, api.status(poll(first)));

        Ceremony second = startPasskeySignIn();
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + second.id() + "/finish", null,
                passkey.assertionWithCounter(second.publicKey().path("challenge").asString(), 3))));
    }

    @Test
    void anotherUsersMfaTokenCannotPollMyCeremony() {
        SoftPasskey passkey = addPasskey();
        Ceremony c = startPasskeySignIn();
        api.post("/v1/web/passkey/" + c.id() + "/finish", null, passkey.assertion(c.publicKey().path("challenge").asString()));

        api.account("eve", "user");
        MvcResult eveFirst = api.loginResult("eve", Api.PASSWORD);
        assertTrue(api.body(eveFirst).has("token"), "eve has no second factor, so this is a plain session");
        String bogus = "A".repeat(43);
        assertEquals(401, api.status(api.post("/v1/auth/mfa/passkey/poll", null, "{\"mfaToken\":\"" + bogus + "\",\"ceremonyId\":\"" + c.id() + "\"}")));
        assertEquals(200, api.status(poll(c)), "the real challenge still works");
    }

    @Test
    void startingAPasskeyStepNeedsARealChallengeAndAPasskey() {
        assertEquals(401, api.status(api.post("/v1/auth/mfa/passkey/start", null, "{\"mfaToken\":\"" + "A".repeat(43) + "\"}")));
    }

    // ------------------------------------------------------------------ removing

    @Test
    void removingTheLastPasskeyNeedsThePasswordAndRestoresPasswordOnlySignIn() {
        addPasskey();
        String id = api.body(api.get("/v1/account/security", bobToken)).path("passkeys").get(0).path("id").asString();
        assertEquals(401, api.status(api.post("/v1/account/mfa/passkeys/" + id + "/delete", bobToken,
                "{\"currentAuthKey\":\"" + "A".repeat(43) + "\"}")));
        assertEquals(200, api.status(api.post("/v1/account/mfa/passkeys/" + id + "/delete", bobToken,
                "{\"currentAuthKey\":\"" + key("bob") + "\"}")));
        assertTrue(api.login("bob").has("token"));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM recovery_codes").getFirst());
        assertEquals(400, api.status(api.post("/v1/account/mfa/passkeys/" + id + "/delete", bobToken,
                "{\"currentAuthKey\":\"" + key("bob") + "\"}")), "already gone");
    }

    @Test
    void aPasskeyBelongsToOneAccountOnly() {
        addPasskey();
        api.account("eve", "user");
        String eve = api.token("eve");
        String id = api.body(api.get("/v1/account/security", bobToken)).path("passkeys").get(0).path("id").asString();
        assertEquals(400, api.status(api.post("/v1/account/mfa/passkeys/" + id + "/delete", eve,
                "{\"currentAuthKey\":\"" + key("eve") + "\"}")));
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM passkeys").getFirst());
    }

    // ------------------------------------------------------------------ the web page

    @Test
    void theBrowserPageIsServedWithAStrictPolicyAndNoCaching() {
        MvcResult page = api.getPage("/v1/web/passkey/" + "A".repeat(43), "text/html,application/xhtml+xml,*/*;q=0.8");
        assertEquals(200, api.status(page));
        assertTrue(page.getResponse().getContentType().startsWith("text/html"));
        assertTrue(api.text(page).contains("/v1/web/passkey.js"));
        assertFalse(api.text(page).contains("<script>"), "no inline script, so the policy can forbid it");
        String csp = page.getResponse().getHeader("Content-Security-Policy");
        assertNotNull(csp);
        assertTrue(csp.contains("default-src 'none'") && csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"));
        assertEquals("no-referrer", page.getResponse().getHeader("Referrer-Policy"));
        assertTrue(page.getResponse().getHeader("Cache-Control").contains("no-store"));

        MvcResult script = api.getPage("/v1/web/passkey.js", "*/*");
        assertEquals(200, api.status(script));
        assertTrue(script.getResponse().getContentType().startsWith("text/javascript"));
        assertTrue(api.text(script).contains("navigator.credentials"));
    }
}
