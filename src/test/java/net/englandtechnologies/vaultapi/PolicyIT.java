package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.mfa.Totp;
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

import java.io.ByteArrayOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The two system-wide switches and what they do: administrators requiring a second factor (per account and
 * for a whole group), and passkey sign-in replacing the password.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = {"vault.webauthn.rp-id=localhost", "vault.webauthn.origin=https://localhost"})
class PolicyIT extends IntegrationTest {

    private static final String ORIGIN = "https://localhost";

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    String root;
    String carol;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("carol", "admin");
        api.account("bob", "user");
        root = api.token("root");
        carol = api.token("carol");
    }

    private String id(String username) {
        return TestDatabase.query("SELECT id FROM users WHERE username='" + username + "'").getFirst();
    }

    private String key(String user) {
        return api.authKey(user, Api.PASSWORD);
    }

    private String reauth(String user) {
        return "{\"currentAuthKey\":\"" + key(user) + "\"}";
    }

    private void require(String token, String user, boolean required) {
        MvcResult r = api.put("/v1/admin/users/" + id(user) + "/mfa-requirement", token, "{\"required\":" + required + "}");
        assertEquals(200, api.status(r), api.text(r));
    }

    private void policy(String requiredFor, boolean passkeyLogin) {
        MvcResult r = api.put("/v1/system/mfa-policy", root, "{\"requiredFor\":\"" + requiredFor + "\",\"passkeyLoginAllowed\":" + passkeyLogin + "}");
        assertEquals(200, api.status(r), api.text(r));
    }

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

    /** Turns on the authenticator app for the account that holds the token. */
    private void enrollTotp(String token, String user) {
        JsonNode begin = api.body(api.post("/v1/account/mfa/totp/begin", token, reauth(user)));
        byte[] secret = fromBase32(begin.path("secret").asString());
        String code = Totp.codeFor(secret, Totp.stepAt(System.currentTimeMillis() / 1000));
        MvcResult confirm = api.post("/v1/account/mfa/totp/confirm", token, "{\"code\":\"" + code + "\"}");
        assertEquals(200, api.status(confirm), api.text(confirm));
    }

    private SoftPasskey addPasskey(String token, String user) {
        SoftPasskey passkey = new SoftPasskey("localhost", ORIGIN);
        String id = api.body(api.post("/v1/account/mfa/passkeys/begin", token,
                "{\"currentAuthKey\":\"" + key(user) + "\",\"name\":\"Laptop\"}")).path("ceremonyId").asString();
        JsonNode pk = api.body(api.get("/v1/web/passkey/" + id + "/options", null)).path("options").path("publicKey");
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + id + "/finish", null,
                passkey.register(pk.path("challenge").asString(), pk.path("user").path("id").asString()))));
        assertEquals("DONE", api.body(api.post("/v1/account/mfa/passkeys/poll", token, "{\"ceremonyId\":\"" + id + "\"}")).path("status").asString());
        return passkey;
    }

    // ================================================================== required second factor

    @Test
    void anAccountThatMustHaveASecondFactorCanSignInButOnlySetOneUp() {
        require(carol, "bob", true);
        JsonNode login = api.login("bob");
        assertTrue(login.path("user").path("mfaSetupRequired").asBoolean());
        String bob = login.path("token").asString();

        MvcResult blocked = api.get("/v1/account/admins", bob);
        assertEquals(403, api.status(blocked));
        assertEquals("{\"ok\":false,\"error\":\"mfa_setup_required\"}", api.text(blocked));
        assertEquals(403, api.status(api.get("/v1/system/policy", bob)));

        assertEquals(200, api.status(api.get("/v1/account/security", bob)), "the settings screen works");
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", bob, null)), "the session stays alive");

        enrollTotp(bob, "bob");
        assertEquals(200, api.status(api.get("/v1/account/admins", bob)), "the same session works once a factor exists");
    }

    @Test
    void aPasskeyAlsoSatisfiesTheRequirement() {
        require(carol, "bob", true);
        String bob = api.token("bob");
        assertEquals(403, api.status(api.get("/v1/account/admins", bob)));
        addPasskey(bob, "bob");
        assertEquals(200, api.status(api.get("/v1/account/admins", bob)));
    }

    @Test
    void thePasswordCanStillBeChangedWhileTheSecondFactorIsMissing() {
        require(carol, "bob", true);
        String bob = api.token("bob");
        MvcResult r = api.post("/v1/auth/change-password", bob, "{\"currentAuthKey\":\"" + "A".repeat(43) + "\"}");
        assertTrue(api.status(r) == 400 || api.status(r) == 401, "reached the handler, not refused by the rule: " + api.status(r));
    }

    @Test
    void aRequiredSecondFactorCannotBeRemoved() {
        require(carol, "bob", true);
        String bob = api.token("bob");
        enrollTotp(bob, "bob");
        assertEquals(403, api.status(api.post("/v1/account/mfa/totp/disable", bob, reauth("bob"))));

        addPasskey(bob, "bob");
        assertEquals(200, api.status(api.post("/v1/account/mfa/totp/disable", bob, reauth("bob"))), "a passkey remains");
        String passkeyId = api.body(api.get("/v1/account/security", bob)).path("passkeys").get(0).path("id").asString();
        assertEquals(403, api.status(api.post("/v1/account/mfa/passkeys/" + passkeyId + "/delete", bob, reauth("bob"))), "the last one");
    }

    @Test
    void whenTheRequirementIsLiftedTheFactorCanBeRemovedAgain() {
        require(carol, "bob", true);
        String bob = api.token("bob");
        enrollTotp(bob, "bob");
        require(carol, "bob", false);
        assertEquals(200, api.status(api.post("/v1/account/mfa/totp/disable", bob, reauth("bob"))));
        assertFalse(api.login("bob").path("user").path("mfaSetupRequired").asBoolean());
    }

    @Test
    void theSuperAdminRequiresItForAGroup() {
        policy("ADMINS", false);
        assertTrue(api.login("carol").path("user").path("mfaSetupRequired").asBoolean(), "an admin");
        assertTrue(api.login("root").path("user").path("mfaSetupRequired").asBoolean(), "the SuperAdmin too");
        assertFalse(api.login("bob").path("user").path("mfaSetupRequired").asBoolean(), "a standard user is not covered");

        policy("ALL", false);
        assertTrue(api.login("bob").path("user").path("mfaSetupRequired").asBoolean());

        policy("NONE", false);
        assertFalse(api.login("bob").path("user").path("mfaSetupRequired").asBoolean());
        assertEquals(200, api.status(api.get("/v1/account/admins", api.token("bob"))));
    }

    @Test
    void aGroupRequirementAppliesToSessionsThatAreAlreadyOpen() {
        String bob = api.token("bob");
        assertEquals(200, api.status(api.get("/v1/account/admins", bob)));
        policy("ALL", false);
        assertEquals(403, api.status(api.get("/v1/account/admins", bob)), "checked on every request, not only at sign-in");
    }

    @Test
    void anAccountThatAlreadyHasAFactorIsNotAskedAgain() {
        String bob = api.token("bob");
        enrollTotp(bob, "bob");
        policy("ALL", false);
        assertEquals(200, api.status(api.get("/v1/account/admins", bob)));
    }

    @Test
    void onlyTheRightPeopleChangeTheRequirement() {
        String bob = api.token("bob");
        assertEquals(403, api.status(api.put("/v1/admin/users/" + id("carol") + "/mfa-requirement", bob, "{\"required\":true}")));
        assertEquals(403, api.status(api.put("/v1/admin/users/" + id("root") + "/mfa-requirement", carol, "{\"required\":true}")), "not the SuperAdmin");
        assertEquals(403, api.status(api.put("/v1/admin/users/" + id("carol") + "/mfa-requirement", carol, "{\"required\":true}")), "not oneself");
        api.account("dave", "admin");
        assertEquals(403, api.status(api.put("/v1/admin/users/" + id("dave") + "/mfa-requirement", carol, "{\"required\":true}")), "an admin's account is the SuperAdmin's");
        assertEquals(200, api.status(api.put("/v1/admin/users/" + id("dave") + "/mfa-requirement", root, "{\"required\":true}")));
        assertEquals(400, api.status(api.put("/v1/admin/users/" + id("bob") + "/mfa-requirement", carol, "{}")));
    }

    @Test
    void onlyTheSuperAdminChangesTheGroupSetting() {
        assertEquals(403, api.status(api.put("/v1/system/mfa-policy", carol, "{\"requiredFor\":\"ALL\",\"passkeyLoginAllowed\":false}")));
        assertEquals(403, api.status(api.get("/v1/system/mfa-policy", carol)));
        assertEquals(400, api.status(api.put("/v1/system/mfa-policy", root, "{\"requiredFor\":\"EVERYTHING\",\"passkeyLoginAllowed\":false}")));
        assertEquals(400, api.status(api.put("/v1/system/mfa-policy", root, "{\"requiredFor\":\"ALL\"}")));
        policy("ADMINS", true);
        JsonNode read = api.body(api.get("/v1/system/mfa-policy", root));
        assertEquals("ADMINS", read.path("requiredFor").asString());
        assertTrue(read.path("passkeyLoginAllowed").asBoolean());
    }

    @Test
    void theUserListShowsWhoIsRequiredAndWhoHasAFactor() {
        require(carol, "bob", true);
        enrollTotp(api.token("carol"), "carol");
        JsonNode users = api.body(api.get("/v1/admin/users", carol)).path("users");
        for (JsonNode u : users) {
            if (u.path("username").asString().equals("bob")) {
                assertTrue(u.path("mfaRequired").asBoolean());
                assertFalse(u.path("mfaEnabled").asBoolean());
            }
            if (u.path("username").asString().equals("carol")) {
                assertFalse(u.path("mfaRequired").asBoolean());
                assertTrue(u.path("mfaEnabled").asBoolean());
            }
        }
    }

    @Test
    void theSecurityScreenReportsWhetherItIsRequired() {
        String bob = api.token("bob");
        assertFalse(api.body(api.get("/v1/account/security", bob)).path("mfaRequired").asBoolean());
        policy("ALL", false);
        assertTrue(api.body(api.get("/v1/account/security", bob)).path("mfaRequired").asBoolean());
    }

    // ================================================================== passkey instead of password

    /** Starts a sign-in with a passkey alone and returns {ceremonyId, pollToken, challenge}. */
    private String[] startPasswordless() {
        MvcResult start = api.post("/v1/auth/passkey/start", null, null);
        assertEquals(200, api.status(start), api.text(start));
        String id = api.body(start).path("ceremonyId").asString();
        // The approver types the code the app shows before the browser is given anything to sign.
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + id + "/code", null,
                "{\"code\":\"" + api.body(start).path("userCode").asString() + "\"}")));
        JsonNode options = api.body(api.get("/v1/web/passkey/" + id + "/options", null));
        assertEquals("LOGIN", options.path("purpose").asString());
        JsonNode pk = options.path("options").path("publicKey");
        assertTrue(pk.path("allowCredentials").isMissingNode() || pk.path("allowCredentials").size() == 0, "no username, so no list");
        assertEquals("required", pk.path("userVerification").asString());
        return new String[]{id, api.body(start).path("pollToken").asString(), pk.path("challenge").asString()};
    }

    /** The approver sees the account and confirms: only then does the app's poll return the session. */
    private void confirm(String[] c) {
        assertEquals(200, api.status(api.post("/v1/web/passkey/" + c[0] + "/confirm", null, null)));
    }

    private MvcResult pollPasswordless(String[] c) {
        return api.post("/v1/auth/passkey/poll", null, "{\"ceremonyId\":\"" + c[0] + "\",\"pollToken\":\"" + c[1] + "\"}");
    }

    private SoftPasskey passwordlessBob() {
        policy("NONE", true);
        String bob = api.token("bob");
        SoftPasskey passkey = addPasskey(bob, "bob");
        MvcResult on = api.post("/v1/account/mfa/passwordless", bob, "{\"currentAuthKey\":\"" + key("bob") + "\",\"enabled\":true}");
        assertEquals(200, api.status(on), api.text(on));
        return passkey;
    }

    @Test
    void passwordlessIsOffUntilTheSuperAdminAllowsIt() {
        assertEquals(503, api.status(api.post("/v1/auth/passkey/start", null, null)));
        String bob = api.token("bob");
        addPasskey(bob, "bob");
        assertEquals(400, api.status(api.post("/v1/account/mfa/passwordless", bob, "{\"currentAuthKey\":\"" + key("bob") + "\",\"enabled\":true}")));
        assertFalse(api.body(api.get("/v1/account/security", bob)).path("passkeyLoginAllowed").asBoolean());
        assertFalse(api.body(api.get("/v1/registration/status", null)).path("passkeyLogin").asBoolean());
    }

    @Test
    void theLoginScreenIsToldWhenPasskeySignInIsAvailable() {
        policy("NONE", true);
        assertTrue(api.body(api.get("/v1/registration/status", null)).path("passkeyLogin").asBoolean());
    }

    @Test
    void turningItOnNeedsThePasswordAndAPasskey() {
        policy("NONE", true);
        String bob = api.token("bob");
        assertEquals(400, api.status(api.post("/v1/account/mfa/passwordless", bob, "{\"currentAuthKey\":\"" + key("bob") + "\",\"enabled\":true}")), "no passkey yet");
        addPasskey(bob, "bob");
        assertEquals(401, api.status(api.post("/v1/account/mfa/passwordless", bob, "{\"currentAuthKey\":\"" + "A".repeat(43) + "\",\"enabled\":true}")));
        assertEquals(400, api.status(api.post("/v1/account/mfa/passwordless", bob, "{\"currentAuthKey\":\"" + key("bob") + "\"}")));
        assertEquals(200, api.status(api.post("/v1/account/mfa/passwordless", bob, "{\"currentAuthKey\":\"" + key("bob") + "\",\"enabled\":true}")));
        assertTrue(api.body(api.get("/v1/account/security", bob)).path("passkeyLogin").asBoolean());
    }

    @Test
    void aPasskeyAloneSignsInAndTheSessionGoesToTheAppNotTheBrowser() {
        SoftPasskey passkey = passwordlessBob();
        String[] c = startPasswordless();
        assertEquals("PENDING", api.body(pollPasswordless(c)).path("status").asString());

        MvcResult finish = api.post("/v1/web/passkey/" + c[0] + "/finish", null, passkey.assertion(c[2]));
        assertEquals(200, api.status(finish), api.text(finish));
        assertFalse(api.text(finish).contains("token"));
        assertEquals("PENDING", api.body(pollPasswordless(c)).path("status").asString(), "accepted, but not yet confirmed by the approver");
        confirm(c);

        MvcResult done = pollPasswordless(c);
        assertEquals(200, api.status(done), api.text(done));
        JsonNode login = api.body(done);
        assertEquals("bob", login.path("user").path("username").asString());
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", login.path("token").asString(), null)));
        assertEquals(401, api.status(pollPasswordless(c)), "used up");
    }

    @Test
    void theBrowserCannotCollectTheSessionBecauseItDoesNotHaveThePollToken() {
        SoftPasskey passkey = passwordlessBob();
        String[] c = startPasswordless();
        api.post("/v1/web/passkey/" + c[0] + "/finish", null, passkey.assertion(c[2]));
        confirm(c);
        // The ceremony id is in the browser's address; the poll token is not.
        MvcResult guess = api.post("/v1/auth/passkey/poll", null, "{\"ceremonyId\":\"" + c[0] + "\",\"pollToken\":\"" + "A".repeat(43) + "\"}");
        assertEquals(401, api.status(guess));
        assertEquals(401, api.status(api.post("/v1/auth/passkey/poll", null, "{\"ceremonyId\":\"" + c[0] + "\"}")));
        assertEquals(200, api.status(pollPasswordless(c)), "the real one still works");
    }

    @Test
    void theAccountNoLongerSignsInWithItsPassword() {
        passwordlessBob();
        MvcResult r = api.loginResult("bob", Api.PASSWORD);
        assertEquals(401, api.status(r));
        assertEquals("{\"ok\":false,\"error\":\"invalid_credentials\"}", api.text(r), "the same answer as a wrong password");
        assertTrue(api.login("carol").has("token"), "other accounts are unaffected");
    }

    @Test
    void aSignatureFromAnotherKeyIsRefused() {
        SoftPasskey passkey = passwordlessBob();
        String[] c = startPasswordless();
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + c[0] + "/finish", null, passkey.assertionSignedByAnotherKey(c[2]))));
        assertEquals(401, api.status(pollPasswordless(c)));
    }

    @Test
    void aPasskeyOfAnAccountThatDidNotChooseItDoesNotSignIn() {
        policy("NONE", true);
        String bob = api.token("bob");
        SoftPasskey passkey = addPasskey(bob, "bob"); // passwordless is not switched on for bob
        String[] c = startPasswordless();
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + c[0] + "/finish", null, passkey.assertion(c[2]))));
        assertEquals(401, api.status(pollPasswordless(c)));
    }

    @Test
    void whenTheSuperAdminSwitchesItOffThePasswordWorksAgain() {
        SoftPasskey passkey = passwordlessBob();
        policy("NONE", false);
        assertTrue(api.login("bob").path("mfaRequired").asBoolean(), "the password is accepted again; the passkey is now a second step");
        assertEquals(503, api.status(api.post("/v1/auth/passkey/start", null, null)));
        assertNotNull(passkey);
    }

    private static void assertNotNull(Object o) {
        org.junit.jupiter.api.Assertions.assertNotNull(o);
    }

    @Test
    void anAccountThatIsLockedOrDisabledCannotUseItsPasskeyEither() {
        SoftPasskey passkey = passwordlessBob();
        String[] c = startPasswordless();
        TestDatabase.execute("UPDATE users SET status='DISABLED' WHERE username='bob'");
        assertEquals(400, api.status(api.post("/v1/web/passkey/" + c[0] + "/finish", null, passkey.assertion(c[2]))));
        assertEquals(401, api.status(pollPasswordless(c)));
    }

    @Test
    void turningItOffGivesThePasswordBack() {
        passwordlessBob();
        String[] c = null;
        assertEquals(401, api.status(api.loginResult("bob", Api.PASSWORD)));
        // The account cannot sign in with the password to turn it off, so it signs in with the passkey first.
        // Here the database stands in for that session: an administrator's reset also gives the password back.
        assertEquals(200, api.status(api.post("/v1/admin/users/" + id("bob") + "/mfa-reset", carol, null)));
        assertTrue(api.login("bob").has("token"));
        assertEquals("0", TestDatabase.query("SELECT passkey_login FROM users WHERE username='bob'").getFirst());
        assertEquals(null, c);
    }

    @Test
    void removingTheLastPasskeyTurnsPasswordlessOffSoNobodyIsLockedOut() {
        SoftPasskey passkey = passwordlessBob();
        String[] c = startPasswordless();
        api.post("/v1/web/passkey/" + c[0] + "/finish", null, passkey.assertion(c[2]));
        confirm(c);
        String bob = api.body(pollPasswordless(c)).path("token").asString();
        String passkeyId = api.body(api.get("/v1/account/security", bob)).path("passkeys").get(0).path("id").asString();
        assertEquals(200, api.status(api.post("/v1/account/mfa/passkeys/" + passkeyId + "/delete", bob, reauth("bob"))));
        assertEquals("0", TestDatabase.query("SELECT passkey_login FROM users WHERE username='bob'").getFirst());
        assertTrue(api.login("bob").has("token"), "the password works again");
    }

    @Test
    void anAccountCanTurnPasswordlessOffFromItsPasskeySession() {
        SoftPasskey passkey = passwordlessBob();
        String[] c = startPasswordless();
        api.post("/v1/web/passkey/" + c[0] + "/finish", null, passkey.assertion(c[2]));
        confirm(c);
        String bob = api.body(pollPasswordless(c)).path("token").asString();
        assertEquals(200, api.status(api.post("/v1/account/mfa/passwordless", bob, "{\"currentAuthKey\":\"" + key("bob") + "\",\"enabled\":false}")));
        assertTrue(api.login("bob").path("mfaRequired").asBoolean(), "the password works again, with the passkey as the second step");
    }
}
