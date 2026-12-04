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
 * Registration is a public endpoint, so it is limited per address and in total. Two per address and
 * three in total per hour here, to make the limits visible.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = {"vault.limits.register-per-ip-per-hour=2", "vault.limits.register-global-per-hour=3"})
class RegistrationRateLimitIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.put("/v1/system/registration", api.token("root"), "{\"mode\":\"OPEN\"}");
    }

    private MvcResult register(Api as, String name) {
        return as.post("/v1/register", null, as.newAccountJson("", name, name + "-password-123"));
    }

    @Test
    void oneAddressIsLimitedAndToldHowLongToWait() {
        // Each test uses its own address; the limiters live as long as the application does.
        Api me = new Api(mvc, accounts, hasher).from(Api.freshAddress());
        assertEquals(200, api.status(register(me, "first")));
        assertEquals(200, api.status(register(me, "second")));
        MvcResult refused = register(me, "third");
        assertEquals(429, api.status(refused));
        assertTrue(Integer.parseInt(refused.getResponse().getHeader("Retry-After")) >= 1);
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM users WHERE username='third'").getFirst());
    }
}
