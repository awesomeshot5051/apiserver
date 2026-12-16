package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Every challenge is a database row, so the number handed out in a minute is bounded across all clients, however many
 * addresses they come from.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.limits.login-global-per-minute=5")
class LoginV2GlobalLimitIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;

    @Test
    void theTotalNumberOfChallengesPerMinuteIsBoundedAcrossAddresses() {
        Api api = new Api(mvc, accounts, hasher);
        for (int i = 0; i < 5; i++) {
            assertEquals(200, api.status(api.from(Api.freshAddress()).post("/v2/auth/begin", null,
                    "{\"username\":\"nobody\",\"schemes\":[\"sig\"]}")), "challenge " + i);
        }
        assertEquals(429, api.status(api.from(Api.freshAddress()).post("/v2/auth/begin", null,
                "{\"username\":\"nobody\",\"schemes\":[\"sig\"]}")));
        assertEquals("5", TestDatabase.query("SELECT COUNT(*) FROM auth_exchanges").getFirst());
    }
}
