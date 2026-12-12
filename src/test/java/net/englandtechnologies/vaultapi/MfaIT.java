package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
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
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Authenticator-app (TOTP) second factor and recovery codes, end to end through the real application and
 * database: enrolling, signing in with and without the factor, replay, lockout and the way back in.
 */
@Testcontainers(disabledWithoutDocker = true)
class MfaIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    String bobToken;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("carol", "admin");
        api.account("bob", "user");
        bobToken = api.token("bob");
    }

    // ------------------------------------------------------------------ helpers

    private String key(String user) {
        return api.authKey(user, Api.PASSWORD);
    }

    private String reauth(String user) {
        return "{\"currentAuthKey\":\"" + key(user) + "\"}";
    }

    private static long now() {
        return System.currentTimeMillis() / 1000;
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

    /** What an authenticator app shows for a step relative to now. */
    private static String code(byte[] secret, int stepsFromNow) {
        return Totp.codeFor(secret, Totp.stepAt(now()) + stepsFromNow);
    }

    private record Enrolled(byte[] secret, List<String> recoveryCodes) {
    }

    /** Turns the authenticator app on for bob. The confirming code is the previous step, so a login can use a later one. */
    private Enrolled enrollBob() {
        JsonNode begin = api.body(api.post("/v1/account/mfa/totp/begin", bobToken, reauth("bob")));
        byte[] secret = fromBase32(begin.path("secret").asString());
        MvcResult confirm = api.post("/v1/account/mfa/totp/confirm", bobToken, "{\"code\":\"" + code(secret, -1) + "\"}");
        assertEquals(200, api.status(confirm), api.text(confirm));
        List<String> codes = new ArrayList<>();
        api.body(confirm).path("recoveryCodes").forEach(n -> codes.add(n.asString()));
        return new Enrolled(secret, codes);
    }

    private JsonNode firstStep(String user) {
        MvcResult r = api.loginResult(user, Api.PASSWORD);
        assertEquals(200, api.status(r), api.text(r));
        return api.body(r);
    }

    private MvcResult verify(String mfaToken, String method, String code) {
        return api.post("/v1/auth/mfa/verify", null,
                "{\"mfaToken\":\"" + mfaToken + "\",\"method\":\"" + method + "\",\"code\":\"" + code + "\"}");
    }

    // ------------------------------------------------------------------ enrolling

    @Test
    void anAccountWithoutASecondFactorSignsInWithThePasswordAlone() {
        JsonNode login = firstStep("bob");
        assertTrue(login.has("token"));
        assertFalse(login.has("mfaRequired"));
    }

    @Test
    void enrollingNeedsThePasswordAgainAndAWrongOneCountsAsAFailedLogin() {
        assertEquals(401, api.status(api.post("/v1/account/mfa/totp/begin", bobToken,
                "{\"currentAuthKey\":\"" + "A".repeat(43) + "\"}")));
        assertEquals("1", TestDatabase.query("SELECT failed_attempts FROM users WHERE username='bob'").getFirst());
        assertEquals(400, api.status(api.post("/v1/account/mfa/totp/begin", bobToken, "{\"currentAuthKey\":\"short\"}")));
        assertEquals(401, api.status(api.post("/v1/account/mfa/totp/begin", null, reauth("bob"))), "no session");
    }

    @Test
    void aSecretDoesNothingUntilTheAppProvesItShowsTheRightCodes() {
        JsonNode begin = api.body(api.post("/v1/account/mfa/totp/begin", bobToken, reauth("bob")));
        assertTrue(begin.path("uri").asString().startsWith("otpauth://totp/ETVaultGuard:bob?secret="));
        byte[] secret = fromBase32(begin.path("secret").asString());
        assertEquals(20, secret.length);

        assertTrue(api.login("bob").has("token"), "not active yet, so sign-in is unchanged");
        assertEquals(400, api.status(api.post("/v1/account/mfa/totp/confirm", bobToken, "{\"code\":\"000000\"}")));
        assertFalse(api.body(api.get("/v1/account/security", bobToken)).path("totpEnabled").asBoolean());

        assertEquals(200, api.status(api.post("/v1/account/mfa/totp/confirm", bobToken, "{\"code\":\"" + code(secret, 0) + "\"}")));
        assertTrue(api.body(api.get("/v1/account/security", bobToken)).path("totpEnabled").asBoolean());
    }

    @Test
    void theSecretIsStoredEncryptedNotAsBase32() {
        JsonNode begin = api.body(api.post("/v1/account/mfa/totp/begin", bobToken, reauth("bob")));
        byte[] secret = fromBase32(begin.path("secret").asString());
        String stored = TestDatabase.query("SELECT HEX(secret_enc) FROM user_totp").getFirst();
        StringBuilder hex = new StringBuilder();
        for (byte b : secret) {
            hex.append(String.format("%02X", b));
        }
        assertFalse(stored.contains(hex), "the raw secret must not be in the database");
        assertTrue(stored.startsWith("01"), "version byte of the sealed value");
    }

    @Test
    void confirmingGivesTenRecoveryCodesOnceAndOnlyTheirHashesAreStored() {
        Enrolled e = enrollBob();
        assertEquals(10, e.recoveryCodes().size());
        assertEquals("10", TestDatabase.query("SELECT COUNT(*) FROM recovery_codes").getFirst());
        String hashes = String.join(",", TestDatabase.query("SELECT HEX(code_hash) FROM recovery_codes"));
        for (String c : e.recoveryCodes()) {
            assertFalse(hashes.toLowerCase().contains(c.replace("-", "")));
        }
        assertEquals(10, api.body(api.get("/v1/account/security", bobToken)).path("recoveryCodesLeft").asInt());
    }

    @Test
    void youCannotStartAgainWhileOneIsActive() {
        enrollBob();
        assertEquals(400, api.status(api.post("/v1/account/mfa/totp/begin", bobToken, reauth("bob"))));
    }

    // ------------------------------------------------------------------ signing in

    @Test
    void afterEnrollingTheKeyAloneNoLongerGivesASession() {
        enrollBob();
        JsonNode step = firstStep("bob");
        assertTrue(step.path("mfaRequired").asBoolean());
        assertFalse(step.has("token"), "no session yet");
        assertEquals(43, step.path("mfaToken").asString().length());
        assertEquals(300, step.path("expiresInSeconds").asInt());
        assertEquals("[\"totp\",\"recovery\"]", step.path("methods").toString());
    }

    @Test
    void theRightCodeCompletesTheSignInAndTheSessionWorks() {
        Enrolled e = enrollBob();
        String mfaToken = firstStep("bob").path("mfaToken").asString();
        int successesBefore = Integer.parseInt(TestDatabase.query("SELECT COUNT(*) FROM login_attempts WHERE outcome='SUCCESS'").getFirst());
        MvcResult done = verify(mfaToken, "totp", code(e.secret(), 0));
        assertEquals(200, api.status(done), api.text(done));
        JsonNode login = api.body(done);
        assertEquals(successesBefore + 1, Integer.parseInt(TestDatabase.query("SELECT COUNT(*) FROM login_attempts WHERE outcome='SUCCESS'").getFirst()),
                "the success is recorded when the second step passes, not before");
        assertEquals("bob", login.path("user").path("username").asString());
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", login.path("token").asString(), null)));
    }

    @Test
    void theMfaTokenIsNotASessionToken() {
        enrollBob();
        String mfaToken = firstStep("bob").path("mfaToken").asString();
        assertEquals(401, api.status(api.post("/v1/auth/keepalive", mfaToken, null)));
        assertEquals(401, api.status(api.get("/v1/account/security", mfaToken)));
    }

    @Test
    void aCodeWorksOnlyOnce() {
        Enrolled e = enrollBob();
        String code = code(e.secret(), 0);
        assertEquals(200, api.status(verify(firstStep("bob").path("mfaToken").asString(), "totp", code)));
        assertEquals(401, api.status(verify(firstStep("bob").path("mfaToken").asString(), "totp", code)), "same code again");
        assertEquals(401, api.status(verify(firstStep("bob").path("mfaToken").asString(), "totp", code(e.secret(), -1))), "an older code");
        assertEquals(200, api.status(verify(firstStep("bob").path("mfaToken").asString(), "totp", code(e.secret(), 1))), "the next one");
    }

    @Test
    void theConfirmingCodeCannotBeReusedToSignIn() {
        JsonNode begin = api.body(api.post("/v1/account/mfa/totp/begin", bobToken, reauth("bob")));
        byte[] secret = fromBase32(begin.path("secret").asString());
        String code = code(secret, 0);
        api.post("/v1/account/mfa/totp/confirm", bobToken, "{\"code\":\"" + code + "\"}");
        assertEquals(401, api.status(verify(firstStep("bob").path("mfaToken").asString(), "totp", code)));
    }

    @Test
    void wrongCodesLockTheAccountLikeWrongPasswords() {
        Enrolled e = enrollBob();
        for (int i = 0; i < 5; i++) {
            String mfaToken = firstStep("bob").path("mfaToken").asString();
            assertEquals(401, api.status(verify(mfaToken, "totp", "000000")), "try " + i);
        }
        assertEquals("5", TestDatabase.query("SELECT COUNT(*) FROM login_attempts WHERE outcome='MFA_FAILED'").getFirst());
        assertTrue(TestDatabase.query("SELECT locked_until IS NOT NULL FROM users WHERE username='bob'").getFirst().equals("1"));
        assertEquals(401, api.status(api.loginResult("bob", Api.PASSWORD)), "locked: not even the right password");
        assertNotEquals(0, e.secret().length);
    }

    @Test
    void aChallengeSurvivesFourWrongTriesAndThenTheRightCodeWorks() {
        Enrolled e = enrollBob();
        String mfaToken = firstStep("bob").path("mfaToken").asString();
        for (int i = 0; i < 4; i++) {
            assertEquals(401, api.status(verify(mfaToken, "totp", "000000")));
        }
        assertEquals(200, api.status(verify(mfaToken, "totp", code(e.secret(), 0))), "four wrong tries left it alive");
    }

    @Test
    void fiveWrongTriesEndTheChallengeAndTheRightCodeIsTooLate() {
        Enrolled e = enrollBob();
        String mfaToken = firstStep("bob").path("mfaToken").asString();
        for (int i = 0; i < 5; i++) {
            assertEquals(401, api.status(verify(mfaToken, "totp", "000000")));
        }
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM mfa_challenges").getFirst(), "the challenge is gone");
        assertEquals(401, api.status(verify(mfaToken, "totp", code(e.secret(), 0))));
    }

    @Test
    void aMadeUpOrReusedChallengeIsJustInvalidCredentials() {
        Enrolled e = enrollBob();
        assertEquals(401, api.status(verify("A".repeat(43), "totp", code(e.secret(), 0))));
        assertEquals(401, api.status(verify("short", "totp", code(e.secret(), 0))));
        String mfaToken = firstStep("bob").path("mfaToken").asString();
        assertEquals(200, api.status(verify(mfaToken, "totp", code(e.secret(), 0))));
        assertEquals(401, api.status(verify(mfaToken, "totp", code(e.secret(), 1))), "a challenge is used up by success");
        assertEquals("{\"ok\":false,\"error\":\"invalid_credentials\"}", api.text(verify("A".repeat(43), "totp", "123456")));
    }

    @Test
    void anExpiredChallengeIsRefused() {
        Enrolled e = enrollBob();
        String mfaToken = firstStep("bob").path("mfaToken").asString();
        TestDatabase.execute("UPDATE mfa_challenges SET expires_at = NOW(3) - INTERVAL 1 SECOND");
        assertEquals(401, api.status(verify(mfaToken, "totp", code(e.secret(), 0))));
    }

    @Test
    void anUnknownMethodIsABadRequest() {
        enrollBob();
        String mfaToken = firstStep("bob").path("mfaToken").asString();
        assertEquals(400, api.status(verify(mfaToken, "sms", "123456")));
    }

    @Test
    void aDisabledAccountCannotFinishASignInStartedBeforeItWasDisabled() {
        Enrolled e = enrollBob();
        String mfaToken = firstStep("bob").path("mfaToken").asString();
        TestDatabase.execute("UPDATE users SET status='DISABLED' WHERE username='bob'");
        assertEquals(401, api.status(verify(mfaToken, "totp", code(e.secret(), 0))));
    }

    // ------------------------------------------------------------------ recovery codes

    @Test
    void aRecoveryCodeSignsInOnceAndThenIsGone() {
        Enrolled e = enrollBob();
        String recovery = e.recoveryCodes().getFirst();
        assertEquals(200, api.status(verify(firstStep("bob").path("mfaToken").asString(), "recovery", recovery.toUpperCase())));
        assertEquals(401, api.status(verify(firstStep("bob").path("mfaToken").asString(), "recovery", recovery)), "used up");
        MvcResult second = verify(firstStep("bob").path("mfaToken").asString(), "recovery", e.recoveryCodes().get(1).replace("-", ""));
        assertEquals(200, api.status(second), "another one works, with or without the dash");
        assertEquals(8, api.body(api.get("/v1/account/security", api.body(second).path("token").asString())).path("recoveryCodesLeft").asInt());
    }

    @Test
    void aMadeUpRecoveryCodeFailsAndCountsAsAFailure() {
        enrollBob();
        assertEquals(401, api.status(verify(firstStep("bob").path("mfaToken").asString(), "recovery", "abcde-fghjk")));
        assertEquals("1", TestDatabase.query("SELECT failed_attempts FROM users WHERE username='bob'").getFirst());
    }

    @Test
    void newRecoveryCodesNeedThePasswordAndReplaceTheOldOnes() {
        Enrolled e = enrollBob();
        assertEquals(401, api.status(api.post("/v1/account/mfa/recovery-codes", bobToken, "{\"currentAuthKey\":\"" + "A".repeat(43) + "\"}")));
        JsonNode fresh = api.body(api.post("/v1/account/mfa/recovery-codes", bobToken, reauth("bob")));
        assertEquals(10, fresh.path("recoveryCodes").size());
        assertEquals(401, api.status(verify(firstStep("bob").path("mfaToken").asString(), "recovery", e.recoveryCodes().getFirst())), "old codes are dead");
        assertEquals(200, api.status(verify(firstStep("bob").path("mfaToken").asString(), "recovery", fresh.path("recoveryCodes").get(0).asString())));
    }

    @Test
    void recoveryCodesNeedAFactorToGoWith() {
        assertEquals(400, api.status(api.post("/v1/account/mfa/recovery-codes", bobToken, reauth("bob"))));
    }

    // ------------------------------------------------------------------ turning it off

    @Test
    void disablingNeedsThePasswordThenSignInIsPasswordOnlyAgainAndTheCodesAreGone() {
        enrollBob();
        assertEquals(401, api.status(api.post("/v1/account/mfa/totp/disable", bobToken, "{\"currentAuthKey\":\"" + "A".repeat(43) + "\"}")));
        assertEquals(200, api.status(api.post("/v1/account/mfa/totp/disable", bobToken, reauth("bob"))));
        assertTrue(api.login("bob").has("token"));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM recovery_codes").getFirst());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM user_totp").getFirst());
    }

    @Test
    void oneAccountsFactorsDoNotAffectAnother() {
        enrollBob();
        assertTrue(api.login("carol").has("token"));
    }

    // ------------------------------------------------------------------ administrators

    @Test
    void anAdminCanResetAUsersFactorsAndTheUserSignsInWithThePasswordAgain() {
        enrollBob();
        String carol = api.token("carol");
        String bobId = TestDatabase.query("SELECT id FROM users WHERE username='bob'").getFirst();
        assertEquals(200, api.status(api.post("/v1/admin/users/" + bobId + "/mfa-reset", carol, null)));
        assertTrue(api.login("bob").has("token"));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM user_totp").getFirst());
    }

    @Test
    void anOrdinaryUserCannotResetAnyone() {
        String carolId = TestDatabase.query("SELECT id FROM users WHERE username='carol'").getFirst();
        assertEquals(403, api.status(api.post("/v1/admin/users/" + carolId + "/mfa-reset", bobToken, null)));
    }

    @Test
    void nobodyResetsTheSuperAdminAndAnAdminCannotResetAnAdmin() {
        api.account("dave", "admin");
        String rootId = TestDatabase.query("SELECT id FROM users WHERE username='root'").getFirst();
        String daveId = TestDatabase.query("SELECT id FROM users WHERE username='dave'").getFirst();
        String carol = api.token("carol");
        assertEquals(403, api.status(api.post("/v1/admin/users/" + rootId + "/mfa-reset", carol, null)));
        assertEquals(403, api.status(api.post("/v1/admin/users/" + daveId + "/mfa-reset", carol, null)));
        assertEquals(200, api.status(api.post("/v1/admin/users/" + daveId + "/mfa-reset", api.token("root"), null)), "the SuperAdmin may");
    }

    // ------------------------------------------------------------------ a switched session

    @Test
    void aSwitchedSessionCannotTouchTheRealUsersFactors() {
        String rootToken = api.token("root");
        String bobId = TestDatabase.query("SELECT id FROM users WHERE username='bob'").getFirst();
        MvcResult switched = api.post("/v1/admin/switch-user", rootToken,
                "{\"targetUserId\":\"" + bobId + "\",\"currentAuthKey\":\"" + key("root") + "\"}");
        assertEquals(200, api.status(switched), api.text(switched));
        String asBob = api.body(switched).path("token").asString();
        assertEquals(403, api.status(api.post("/v1/account/mfa/totp/begin", asBob, reauth("bob"))));
        assertEquals(200, api.status(api.get("/v1/account/security", asBob)), "reading the status is fine");
    }

    // ------------------------------------------------------------------ mail that is not configured

    @Test
    void withoutMailConfiguredTheStatusSaysSoAndAskingForACodeIsUnavailable() {
        TestDatabase.execute("UPDATE users SET email='bob@example.com' WHERE username='bob'");
        JsonNode status = api.body(api.get("/v1/account/security", bobToken));
        assertEquals("bob@example.com", status.path("email").asString());
        assertFalse(status.path("emailAvailable").asBoolean());
        assertEquals(503, api.status(api.post("/v1/account/email/send-code", bobToken, null)));
    }

    // ------------------------------------------------------------------ passkeys that are not configured

    @Test
    void passkeysAreReportedAsUnavailableWhenTheServerHasNoWebAddress() {
        JsonNode status = api.body(api.get("/v1/account/security", bobToken));
        assertFalse(status.path("passkeysAvailable").asBoolean());
        assertEquals(503, api.status(api.post("/v1/account/mfa/passkeys/begin", bobToken,
                "{\"currentAuthKey\":\"" + key("bob") + "\",\"name\":\"Laptop\"}")));
    }
}
