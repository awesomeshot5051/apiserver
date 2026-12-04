package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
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
 * The request limits: a flood is refused before any hashing happens, the refusal tells the client
 * how long to wait, and one noisy address does not affect another.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = {"vault.limits.login-per-ip-per-minute=3", "vault.limits.prelogin-per-ip-per-minute=4",
        "vault.limits.health-per-ip-per-minute=2"})
class RateLimitIT extends IntegrationTest {

    private static final String BAD_LOGIN = "{\"username\":\"nobody\",\"authKey\":\"" + "A".repeat(43) + "\"}";

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher).from(Api.freshAddress());
    }

    @Test
    void loginsBeyondTheLimitAreRefusedWithAWaitTime() {
        for (int i = 0; i < 3; i++) {
            assertEquals(401, api.status(api.post("/v1/auth/login", null, BAD_LOGIN)));
        }
        MvcResult refused = api.post("/v1/auth/login", null, BAD_LOGIN);
        assertEquals(429, api.status(refused));
        assertEquals("{\"ok\":false,\"error\":\"rate_limited\"}", api.text(refused));
        int wait = Integer.parseInt(refused.getResponse().getHeader("Retry-After"));
        assertTrue(wait >= 1 && wait <= 60, "Retry-After was " + wait);
    }

    @Test
    void aBurstIsAuditedOnceNotOncePerRequest() {
        for (int i = 0; i < 12; i++) {
            api.post("/v1/auth/login", null, BAD_LOGIN);
        }
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM login_attempts WHERE outcome='RATE_LIMITED'").getFirst());
    }

    @Test
    void oneNoisyAddressDoesNotBlockAnother() {
        for (int i = 0; i < 6; i++) {
            api.post("/v1/auth/login", null, BAD_LOGIN);
        }
        assertEquals(429, api.status(api.post("/v1/auth/login", null, BAD_LOGIN)));
        assertEquals(401, api.status(api.from(Api.freshAddress()).post("/v1/auth/login", null, BAD_LOGIN)));
    }

    @Test
    void preloginAndHealthHaveTheirOwnLimits() {
        for (int i = 0; i < 4; i++) {
            assertEquals(200, api.status(api.post("/v1/auth/prelogin", null, "{\"username\":\"bob\"}")));
        }
        assertEquals(429, api.status(api.post("/v1/auth/prelogin", null, "{\"username\":\"bob\"}")));
        assertEquals(200, api.status(api.get("/v1/health", null)));
        assertEquals(200, api.status(api.get("/v1/health", null)));
        assertEquals(429, api.status(api.get("/v1/health", null)));
    }

    @Test
    void aRefusedRequestIsRefusedBeforeAnyPasswordWorkIsDone() {
        for (int i = 0; i < 3; i++) {
            api.post("/v1/auth/login", null, BAD_LOGIN);
        }
        long start = System.nanoTime();
        for (int i = 0; i < 20; i++) {
            assertEquals(429, api.status(api.post("/v1/auth/login", null, BAD_LOGIN)));
        }
        // 20 hashes (even cheap ones) would take far longer than 20 map lookups.
        assertTrue((System.nanoTime() - start) / 1_000_000 < 2000, "refusals should be nearly free");
    }
}
