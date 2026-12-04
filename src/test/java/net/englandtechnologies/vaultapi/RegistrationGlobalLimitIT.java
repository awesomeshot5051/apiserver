package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The total registrations per hour are limited as well, so many different addresses cannot fill the
 * database between them. Two in total here. This is the only test in the class because the limiter
 * keeps its count for the life of the application.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = {"vault.limits.register-global-per-hour=2"})
class RegistrationGlobalLimitIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;

    @Test
    void differentAddressesShareOneTotal() {
        Api admin = new Api(mvc, accounts, hasher);
        admin.superAdmin("root");
        admin.put("/v1/system/registration", admin.token("root"), "{\"mode\":\"OPEN\"}");
        for (String name : new String[]{"first", "second"}) {
            Api from = new Api(mvc, accounts, hasher).from(Api.freshAddress());
            assertEquals(200, from.status(from.post("/v1/register", null, from.newAccountJson("", name, name + "-password-123"))));
        }
        Api another = new Api(mvc, accounts, hasher).from(Api.freshAddress());
        assertEquals(429, another.status(another.post("/v1/register", null, another.newAccountJson("", "third", "third-password-123"))));
    }
}
