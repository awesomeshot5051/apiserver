package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/** The v2 registration shares the old registration's per-address limit (2 per hour here, 5 by default). */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.limits.register-per-ip-per-hour=2")
class RegisterV2LimitIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;

    @Test
    void theThirdRegistrationFromOneAddressIsRefusedWhateverItsProof() {
        Api api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.put("/v1/system/registration", api.token("root"), "{\"mode\":\"OPEN\"}");
        String junk = "{\"username\":\"someone\",\"displayName\":\"x\",\"email\":\"a@example.test\",\"salt\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"iterations\":1,"
                + "\"memoryKiB\":8192,\"parallelism\":1,\"version\":1,\"publicKey\":\"" + "A".repeat(43) + "\",\"challenge\":\"" + "A".repeat(43)
                + "\",\"signature\":\"" + "A".repeat(86) + "\"}";
        assertEquals(400, api.status(api.post("/v2/auth/register", null, junk)));
        assertEquals(400, api.status(api.post("/v2/auth/register", null, junk)));
        MvcResult limited = api.post("/v2/auth/register", null, junk);
        assertEquals(429, api.status(limited));
        assertNotNull(limited.getResponse().getHeader("Retry-After"));
        assertEquals(200, api.from("198.51.100.4").status(api.from("198.51.100.4").post("/v2/auth/register/begin", null, "{\"username\":\"someone\"}")));
    }
}
