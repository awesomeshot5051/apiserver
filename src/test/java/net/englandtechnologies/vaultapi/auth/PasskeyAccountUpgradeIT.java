package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.V2Flow.V2User;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;

import static net.englandtechnologies.vaultapi.auth.V2Flow.INVALID;
import static net.englandtechnologies.vaultapi.auth.V2Flow.one;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * An account that signs in with a passkey alone has a password all the same (it was created with one, and the password is what
 * asks for the password again before a sensitive change). It must be able to move to the v2 login like any other account, even
 * though it can never make the first v2 sign-in that normally finishes the move: a right v2 proof of the password does that instead.
 */
@Testcontainers(disabledWithoutDocker = true)
class PasskeyAccountUpgradeIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    V2Flow flow;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        flow = new V2Flow(api);
        api.superAdmin("root");
        api.account("alice", "user");
    }

    /**
     * A session of an account that signs in with a passkey alone. The test helper can only get a session through the password
     * login, so it is taken first and the account is switched to passkey-only afterwards: the session is the same kind of thing.
     */
    private String passkeyOnlySession() {
        String token = api.token("alice");
        TestDatabase.execute("INSERT INTO system_settings (setting_key, setting_value, updated_at) VALUES ('passkey.login_allowed', 'true', NOW(3))",
                "UPDATE users SET passkey_login = 1 WHERE username = 'alice'");
        return token;
    }

    private String scheme() {
        return one("SELECT auth_scheme FROM users WHERE username = 'alice'");
    }

    private String statusScheme(String token) {
        return api.body(api.get("/v1/account/security", token)).path("loginScheme").asString();
    }

    private MvcResult proofRequest(String token, String proof) {
        return api.post("/v1/account/mfa/totp/begin", token, "{\"reauth\":" + proof + "}");
    }

    @Test
    void theSecurityStatusSaysWhichSchemeTheAccountIsOn() {
        String token = passkeyOnlySession();
        assertEquals("V1", statusScheme(token));
        V2User alice = flow.keyFor("alice");
        assertEquals(200, api.status(api.post("/v2/auth/upgrade", token, flow.upgradeBody(alice, token))));
        assertEquals("V2_PENDING", statusScheme(token));
        assertEquals(200, api.status(proofRequest(token, flow.proof(alice, token))));
        assertEquals("V2", statusScheme(token));
    }

    @Test
    void aPasskeyAccountUpgradesFromASessionAndThenCannotUseEitherPasswordLogin() {
        String token = passkeyOnlySession();
        assertEquals(401, api.status(api.loginResult("alice", Api.PASSWORD)), "the password login is refused for it");
        V2User alice = flow.keyFor("alice");

        MvcResult done = api.post("/v2/auth/upgrade", token, flow.upgradeBody(alice, token));
        assertEquals(200, api.status(done), api.text(done));
        assertEquals("V2_PENDING", scheme());

        MvcResult v2Login = flow.signIn(alice);
        assertEquals(401, api.status(v2Login));
        assertEquals(INVALID, api.text(v2Login));
        assertEquals("V2_PENDING", scheme(), "so a sign-in can never finish the move for this account");
    }

    @Test
    void aRightV2ProofOfThePasswordFinishesTheMoveOnceAndKeepsTheClock() {
        String token = passkeyOnlySession();
        V2User alice = flow.keyFor("alice");
        assertEquals(200, api.status(api.post("/v2/auth/upgrade", token, flow.upgradeBody(alice, token))));
        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'alice' AND v2_upgraded_at IS NULL"));

        assertEquals(200, api.status(proofRequest(token, flow.proof(alice, token))));
        assertEquals("V2", scheme());
        String activatedAt = one("SELECT v2_upgraded_at FROM users WHERE username = 'alice'");
        assertNotEquals("NULL", activatedAt);
        assertNotEquals("never", activatedAt);

        assertEquals(200, api.status(proofRequest(token, flow.proof(alice, token))));
        assertEquals(activatedAt, one("SELECT v2_upgraded_at FROM users WHERE username = 'alice'"), "a second proof does not restart the clock");
    }

    @Test
    void aWrongProofLeavesTheAccountPendingAndCountsAsAFailedLogin() {
        String token = passkeyOnlySession();
        V2User alice = flow.keyFor("alice");
        assertEquals(200, api.status(api.post("/v2/auth/upgrade", token, flow.upgradeBody(alice, token))));
        V2User wrong = new V2User("alice", flow.keyFor("root").key(), flow.keyFor("root").publicKey());

        assertEquals(401, api.status(proofRequest(token, flow.proof(wrong, token))));
        assertEquals("V2_PENDING", scheme());
        assertEquals("1", one("SELECT failed_attempts FROM users WHERE username = 'alice'"));
    }
}
