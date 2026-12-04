package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Sign-in, sessions and the guarantees around them: every failure looks the same, accounts lock
 * after repeated failures, tokens are stored only as hashes, and the HTTP surface answers
 * uniformly.
 */
@Testcontainers(disabledWithoutDocker = true)
class AuthIT extends IntegrationTest {

    private static final String INVALID = "{\"ok\":false,\"error\":\"invalid_credentials\"}";

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("bob", "user");
    }

    @Test
    void signInReturnsASessionTheUserAndTheirAllowedActions() {
        JsonNode login = api.login("bob");
        assertTrue(login.path("ok").asBoolean());
        assertEquals(43, login.path("token").asString().length());
        assertEquals("bob", login.path("user").path("username").asString());
        assertEquals("USER", login.path("user").path("role").asString());
        assertEquals(900, login.path("idleTimeoutSeconds").asInt());
        assertTrue(login.path("expiresAt").asLong() > System.currentTimeMillis());
        java.util.List<String> actions = new java.util.ArrayList<>();
        login.path("allowedActions").forEach(a -> actions.add(a.asString()));
        assertTrue(actions.contains("files.manage"));
        assertFalse(actions.contains("users.create"), "a standard user must not be offered user creation");
    }

    @Test
    void theSuperAdminGetsTheSuperAdminRoleAndEverything() {
        JsonNode login = api.login("root");
        assertEquals("SUPERADMIN", login.path("user").path("role").asString());
        assertEquals(17, login.path("allowedActions").size());
    }

    @Test
    void theTokenIsStoredOnlyAsAHash() {
        String token = api.token("bob");
        assertEquals(1, TestDatabase.query("SELECT COUNT(*) FROM sessions").stream().mapToInt(Integer::parseInt).sum());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM sessions WHERE HEX(token_hash) = HEX('" + token + "')").getFirst());
        assertEquals(32, Integer.parseInt(TestDatabase.query("SELECT LENGTH(token_hash) FROM sessions").getFirst()));
    }

    @Test
    void everyKindOfFailureLooksIdentical() {
        api.account("off", "user", "DISABLED", false);
        String wrongKey = "A".repeat(43);
        MvcResult wrong = api.post("/v1/auth/login", null, "{\"username\":\"bob\",\"authKey\":\"" + wrongKey + "\"}");
        MvcResult unknown = api.post("/v1/auth/login", null, "{\"username\":\"nobody\",\"authKey\":\"" + wrongKey + "\"}");
        MvcResult disabled = api.loginResult("off", Api.PASSWORD); // correct password, disabled account
        for (MvcResult r : new MvcResult[]{wrong, unknown, disabled}) {
            assertEquals(401, api.status(r));
            assertEquals(INVALID, api.text(r));
        }
    }

    @Test
    void anAccountLocksAfterFiveFailuresAndThenRejectsTheCorrectPasswordToo() {
        String wrongKey = "A".repeat(43);
        for (int i = 0; i < 5; i++) {
            assertEquals(401, api.status(api.post("/v1/auth/login", null, "{\"username\":\"bob\",\"authKey\":\"" + wrongKey + "\"}")));
        }
        MvcResult correctButLocked = api.loginResult("bob", Api.PASSWORD);
        assertEquals(401, api.status(correctButLocked));
        assertEquals(INVALID, api.text(correctButLocked));
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM users WHERE username='bob' AND locked_until > NOW()").getFirst());
        assertEquals("5", TestDatabase.query("SELECT COUNT(*) FROM login_attempts WHERE outcome='BAD_CREDENTIALS'").getFirst());
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM login_attempts WHERE outcome='LOCKED'").getFirst());
    }

    @Test
    void aSuccessfulLoginClearsTheFailureCount() {
        String wrongKey = "A".repeat(43);
        for (int i = 0; i < 3; i++) {
            api.post("/v1/auth/login", null, "{\"username\":\"bob\",\"authKey\":\"" + wrongKey + "\"}");
        }
        api.login("bob");
        assertEquals("0", TestDatabase.query("SELECT failed_attempts FROM users WHERE username='bob'").getFirst());
    }

    @Test
    void preloginLooksTheSameForRealAndUnknownAccountsAndTheFakeIsStable() {
        JsonNode real = api.body(api.post("/v1/auth/prelogin", null, "{\"username\":\"bob\"}"));
        JsonNode fake1 = api.body(api.post("/v1/auth/prelogin", null, "{\"username\":\"nobody\"}"));
        JsonNode fake2 = api.body(api.post("/v1/auth/prelogin", null, "{\"username\":\"nobody\"}"));
        assertEquals(real.propertyNames().stream().sorted().toList(), fake1.propertyNames().stream().sorted().toList());
        assertEquals(fake1, fake2);
        assertNotEquals(real.path("salt"), fake1.path("salt"));
        assertEquals("argon2id", fake1.path("kdf").asString());
        assertEquals(22, fake1.path("salt").asString().length());
    }

    @Test
    void usernamesAreCaseInsensitive() {
        assertEquals("bob", api.body(api.loginResult("BOB", Api.PASSWORD)).path("user").path("username").asString());
    }

    @Test
    void keepaliveExtendsTheSessionAndRefreshesTheActions() {
        String token = api.token("bob");
        MvcResult r = api.post("/v1/auth/keepalive", token, null);
        assertEquals(200, api.status(r));
        assertTrue(api.body(r).path("ok").asBoolean());
        assertTrue(api.body(r).path("allowedActions").size() > 0);
    }

    @Test
    void logoutKillsTheToken() {
        String token = api.token("bob");
        assertEquals(200, api.status(api.post("/v1/auth/logout", token, null)));
        MvcResult after = api.post("/v1/auth/keepalive", token, null);
        assertEquals(401, api.status(after));
        assertEquals("{\"ok\":false,\"error\":\"invalid_session\"}", api.text(after));
        assertEquals("Bearer", after.getResponse().getHeader("WWW-Authenticate"));
    }

    @Test
    void badTokensAreRejectedTheSameWay() {
        for (String token : new String[]{"garbage", "A".repeat(43), "A".repeat(100), ""}) {
            assertEquals(401, api.status(api.post("/v1/auth/keepalive", token.isEmpty() ? null : token, null)), token);
        }
    }

    @Test
    void disablingAnAccountEndsItsSessionAtTheNextKeepalive() {
        String token = api.token("bob");
        TestDatabase.execute("UPDATE users SET status='DISABLED' WHERE username='bob'");
        assertEquals(401, api.status(api.post("/v1/auth/keepalive", token, null)));
    }

    @Test
    void anExpiredPasswordIsReportedAsMustChange() {
        TestDatabase.execute("UPDATE users SET password_changed_at = DATE_SUB(NOW(), INTERVAL 200 DAY) WHERE username='bob'");
        assertTrue(api.login("bob").path("user").path("mustChangePassword").asBoolean());
    }

    @Test
    void everyResponseIsMarkedNotToBeCachedOrSniffed() {
        MvcResult ok = api.get("/v1/health", null);
        MvcResult failed = api.post("/v1/auth/login", null, "{\"username\":\"nobody\",\"authKey\":\"" + "A".repeat(43) + "\"}");
        for (MvcResult r : new MvcResult[]{ok, failed}) {
            assertEquals("no-store", r.getResponse().getHeader("Cache-Control"));
            assertEquals("nosniff", r.getResponse().getHeader("X-Content-Type-Options"));
        }
    }

    @Test
    void healthReportsOnline() {
        assertEquals("{\"status\":\"ONLINE\"}", api.text(api.get("/v1/health", null)));
    }

    @Test
    void malformedRequestsGetAUniformErrorBody() {
        assertEquals("{\"ok\":false,\"error\":\"bad_request\"}", api.text(api.post("/v1/auth/login", null, "{not json")));
        assertEquals(400, api.status(api.post("/v1/auth/login", null, "{\"username\":\"a b\",\"authKey\":\"" + "A".repeat(43) + "\"}")));
        assertEquals(400, api.status(api.post("/v1/auth/login", null, "{\"username\":\"bob\",\"authKey\":\"short\"}")));
        assertEquals(400, api.status(api.post("/v1/auth/prelogin", null, "{\"username\":\"\"}")));
    }

    @Test
    void unknownPathsAndWrongMethodsAreJsonToo() {
        MvcResult notFound = api.get("/v1/nothing/here", null);
        assertEquals(404, api.status(notFound));
        assertEquals("{\"ok\":false,\"error\":\"not_found\"}", api.text(notFound));
        MvcResult wrongMethod = api.get("/v1/auth/login", null);
        assertEquals(405, api.status(wrongMethod));
        assertEquals("{\"ok\":false,\"error\":\"method_not_allowed\"}", api.text(wrongMethod));
    }

    @Test
    void oversizedRequestsAreRefused() {
        MvcResult r = api.post("/v1/auth/login", null, "{\"username\":\"" + "a".repeat(20000) + "\"}");
        assertEquals(413, api.status(r));
    }
}
