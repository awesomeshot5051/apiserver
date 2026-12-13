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
 * Server-side sync is wired up but not available. Switching the setting on must not make the server claim it is.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.sync.enabled=true")
class VaultSyncIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;

    @Test
    void turningTheSettingOnDoesNotMakeSyncAvailable() {
        Api api = new Api(mvc, accounts, hasher);
        api.account("bob", "user");
        String token = api.token("bob");
        assertEquals(false, api.body(api.get("/v1/vault/slots", token)).path("sync").path("available").asBoolean());
    }

    @Test
    void thereAreNoFileEndpoints() {
        Api api = new Api(mvc, accounts, hasher);
        api.account("bob", "user");
        String token = api.token("bob");
        assertEquals(404, api.status(api.get("/v1/vault/files", token)));
        assertEquals(404, api.status(api.get("/v1/vault/sync", token)));
    }
}
