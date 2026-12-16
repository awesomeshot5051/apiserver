package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.V2Flow.V2User;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.security.MessageDigest;
import java.util.HexFormat;

import static net.englandtechnologies.vaultapi.auth.V2Flow.INVALID;
import static net.englandtechnologies.vaultapi.auth.V2Flow.one;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * {@code vault.security.v1-login.enabled=false}: the switch that ends the replayable login for everyone. No auth key is accepted
 * for anything (login, re-authentication, password change, upgrade) and nothing is counted against anyone, while the v2 login and
 * the v2 proofs keep working. The accounts that were still on v1 are locked out until an administrator resets them, which is
 * exactly what the list of who is left is for.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.security.v1-login.enabled=false")
class V1LoginOffIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    V2Flow flow;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        flow = new V2Flow(api);
        api.superAdmin("root");
        api.account("bob", "user"); // still on v1
    }

    /** A session made directly in the database, because there is no v1 login to get one from. */
    private String sessionFor(String name) throws Exception {
        String token = "A".repeat(43);
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(token.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        TestDatabase.execute("INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, idle_expires_at, absolute_expires_at) "
                + "SELECT UNHEX('" + HexFormat.of().formatHex(hash) + "'), id, NOW(3), NOW(3), NOW(3) + INTERVAL 15 MINUTE, NOW(3) + INTERVAL 12 HOUR "
                + "FROM users WHERE username = '" + name + "'");
        return token;
    }

    @Test
    void theV1LoginIsRefusedForEveryoneWithTheUniformAnswerAndNothingIsCounted() {
        MvcResult v1 = api.loginResult("bob", Api.PASSWORD);
        assertEquals(401, api.status(v1));
        assertEquals(INVALID, api.text(v1));
        MvcResult unknown = api.post("/v1/auth/login", null, "{\"username\":\"nobody\",\"authKey\":\"" + "A".repeat(43) + "\"}");
        assertEquals(INVALID, api.text(unknown));
        assertEquals("0", one("SELECT failed_attempts FROM users WHERE username = 'bob'"));
        assertEquals("1", one("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'SCHEME_MISMATCH'"));
        assertEquals(200, api.status(api.post("/v1/auth/prelogin", null, "{\"username\":\"bob\"}")), "prelogin is public and unchanged");
    }

    @Test
    void noAuthKeyIsAcceptedForAnythingElseEither() throws Exception {
        String token = sessionFor("bob");
        String key = api.authKey("bob", Api.PASSWORD);
        MvcResult reauth = api.post("/v1/account/mfa/totp/begin", token, "{\"currentAuthKey\":\"" + key + "\"}");
        assertEquals(401, api.status(reauth));
        assertEquals(INVALID, api.text(reauth));
        MvcResult change = api.post("/v1/auth/change-password", token, "{\"currentAuthKey\":\"" + key + "\",\"salt\":\"" + "A".repeat(22)
                + "\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1,\"newAuthKey\":\"" + "A".repeat(43) + "\"}");
        assertEquals(401, api.status(change));
        V2User bob = flow.keyFor("bob");
        MvcResult upgrade = api.post("/v2/auth/upgrade", token, V2Flow.upgradeBody(bob, flow.beginUpgrade(token), key, ""));
        assertEquals(401, api.status(upgrade));
        assertEquals(INVALID, api.text(upgrade));
        assertEquals("V1", one("SELECT auth_scheme FROM users WHERE username = 'bob'"));
        assertEquals("0", one("SELECT failed_attempts FROM users WHERE username = 'bob'"));
    }

    @Test
    void theV2LoginAndV2ProofsKeepWorking() {
        api.account("alice", "user");
        V2User alice = flow.moveToV2("alice");
        String token = flow.token(alice);
        MvcResult r = api.post("/v1/account/mfa/totp/begin", token, "{\"reauth\":" + flow.proof(alice, token) + "}");
        assertEquals(200, api.status(r), api.text(r));
        assertEquals("V2", one("SELECT auth_scheme FROM users WHERE username = 'alice'"));
    }
}
