package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The request limits apply to the v2 login too: challenges are counted with prelogin, signed logins with v1 logins, a refusal
 * says how long to wait, and one noisy address does not affect another.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = {"vault.limits.login-per-ip-per-minute=3", "vault.limits.prelogin-per-ip-per-minute=4"})
class LoginV2LimitsIT extends IntegrationTest {

    private static final String BEGIN = "{\"username\":\"nobody\",\"schemes\":[\"sig\"]}";
    private static final String LOGIN = "{\"username\":\"nobody\",\"challenge\":\"" + "A".repeat(43) + "\",\"signature\":\"" + "A".repeat(86) + "\"}";
    private static final String V1_LOGIN = "{\"username\":\"nobody\",\"authKey\":\"" + "A".repeat(43) + "\"}";

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher).from(Api.freshAddress());
    }

    @Test
    void challengesBeyondTheLimitAreRefusedWithAWaitTimeAndShareTheBucketWithPrelogin() {
        assertEquals(200, api.status(api.post("/v1/auth/prelogin", null, "{\"username\":\"nobody\"}")));
        assertEquals(200, api.status(api.post("/v1/auth/prelogin", null, "{\"username\":\"nobody\"}")));
        assertEquals(200, api.status(api.post("/v2/auth/begin", null, BEGIN)));
        assertEquals(200, api.status(api.post("/v2/auth/begin", null, BEGIN)));
        MvcResult refused = api.post("/v2/auth/begin", null, BEGIN);
        assertEquals(429, api.status(refused));
        assertEquals("{\"ok\":false,\"error\":\"rate_limited\"}", api.text(refused));
        int wait = Integer.parseInt(refused.getResponse().getHeader("Retry-After"));
        assertTrue(wait >= 1 && wait <= 60, "Retry-After was " + wait);
        assertEquals(429, api.status(api.post("/v1/auth/prelogin", null, "{\"username\":\"nobody\"}")), "the bucket is shared");
        assertEquals("2", TestDatabase.query("SELECT COUNT(*) FROM auth_exchanges").getFirst(), "a refused request creates no challenge");
    }

    @Test
    void signedLoginsBeyondTheLimitAreRefusedAndCountedWithV1Logins() {
        assertEquals(401, api.status(api.post("/v1/auth/login", null, V1_LOGIN)));
        assertEquals(401, api.status(api.post("/v2/auth/login", null, LOGIN)));
        assertEquals(401, api.status(api.post("/v2/auth/login", null, LOGIN)));
        MvcResult refused = api.post("/v2/auth/login", null, LOGIN);
        assertEquals(429, api.status(refused));
        assertEquals("{\"ok\":false,\"error\":\"rate_limited\"}", api.text(refused));
        assertEquals(429, api.status(api.post("/v1/auth/login", null, V1_LOGIN)), "v1 and v2 draw on the same bucket");
    }

    @Test
    void aBurstIsAuditedOnceNotOncePerRequest() {
        for (int i = 0; i < 12; i++) {
            api.post("/v2/auth/login", null, LOGIN);
        }
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'RATE_LIMITED'").getFirst());
    }

    @Test
    void oneNoisyAddressDoesNotBlockAnother() {
        for (int i = 0; i < 6; i++) {
            api.post("/v2/auth/login", null, LOGIN);
        }
        assertEquals(429, api.status(api.post("/v2/auth/login", null, LOGIN)));
        assertEquals(401, api.status(api.from(Api.freshAddress()).post("/v2/auth/login", null, LOGIN)));
    }

    @Test
    void upgradesAndReauthenticationProofsDrawOnTheSameLoginBucket() {
        api.account("bob", "user");
        // The session is made from another address, so the limited address starts with a full bucket.
        String token = new Api(mvc, accounts, hasher).from(Api.freshAddress()).token("bob");
        for (int i = 0; i < 3; i++) {
            assertEquals(400, api.status(api.post("/v2/auth/upgrade", token, "{}")), "upgrade " + i);
        }
        MvcResult refused = api.post("/v2/auth/upgrade", token, "{}");
        assertEquals(429, api.status(refused));
        assertEquals("{\"ok\":false,\"error\":\"rate_limited\"}", api.text(refused));

        Api other = new Api(mvc, accounts, hasher).from(Api.freshAddress());
        String key = "A".repeat(43);
        for (int i = 0; i < 3; i++) {
            assertEquals(401, other.status(other.post("/v1/account/mfa/totp/begin", token, "{\"currentAuthKey\":\"" + key + "\"}")), "reauth " + i);
        }
        assertEquals(429, other.status(other.post("/v1/account/mfa/totp/begin", token, "{\"currentAuthKey\":\"" + key + "\"}")));
    }
}
