package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * {@code vault.security.login-v2.enabled=false} switches the v2 login off even when a server id is configured: the rollback
 * switch of step I3.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.security.login-v2.enabled=false")
class LoginV2DisabledIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;

    @Test
    void theSwitchTurnsTheV2LoginOffAndLeavesV1Alone() {
        Api api = new Api(mvc, accounts, hasher);
        api.account("bob", "user");
        assertEquals(404, api.status(api.post("/v2/auth/begin", null, "{\"username\":\"bob\",\"schemes\":[\"sig\"]}")));
        assertEquals(200, api.status(api.loginResult("bob", Api.PASSWORD)));
    }
}
