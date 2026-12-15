package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Without a public origin the v2 registration is not served, exactly like the v2 login, and the old registration is unchanged. */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.security.public-origin=")
class RegisterV2OffIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;

    @Test
    void theV2RegistrationAnswersNotFoundAndTheOldOneStillWorks() {
        Api api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        String root = api.token("root");
        api.put("/v1/system/registration", root, "{\"mode\":\"OPEN\"}");
        for (String path : new String[]{"/v2/auth/register/begin", "/v2/auth/register", "/v2/users"}) {
            assertEquals(404, api.status(api.post(path, root, "{\"username\":\"newcomer\"}")), path);
        }
        assertEquals(200, api.status(api.post("/v1/register", null, api.registerJson("newcomer", "newcomer-password-1"))));
    }
}
