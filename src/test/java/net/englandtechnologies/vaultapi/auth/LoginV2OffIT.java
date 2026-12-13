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
 * Without a server id the v2 endpoints answer as a server that has never heard of them (404), so a client can tell the server
 * is too old for v2, and no challenge is ever stored. v1 is unaffected.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.security.server-id=")
class LoginV2OffIT extends IntegrationTest {

    private static final String NOT_FOUND = "{\"ok\":false,\"error\":\"not_found\"}";

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;

    @Test
    void theV2EndpointsAreNotServedWithoutAServerId() {
        Api api = new Api(mvc, accounts, hasher);
        api.account("bob", "user");
        var begin = api.post("/v2/auth/begin", null, "{\"username\":\"bob\",\"schemes\":[\"sig\"]}");
        assertEquals(404, api.status(begin));
        assertEquals(NOT_FOUND, api.text(begin));
        var login = api.post("/v2/auth/login", null, "{\"username\":\"bob\",\"challenge\":\"" + "A".repeat(43) + "\",\"signature\":\"" + "A".repeat(86) + "\"}");
        assertEquals(404, api.status(login));
        assertEquals(NOT_FOUND, api.text(login));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM auth_exchanges").getFirst());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM login_attempts").getFirst(), "a switched-off endpoint audits nothing");
        assertEquals(200, api.status(api.loginResult("bob", Api.PASSWORD)), "v1 is unaffected");
    }
}
