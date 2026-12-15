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
import static org.junit.jupiter.api.Assertions.assertNotNull;

/** Wrong approval codes are limited per address as well as per ceremony. The limit is 3 here so the test is short (20 by default). */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = {"vault.webauthn.rp-id=localhost", "vault.webauthn.origin=https://localhost",
        "vault.limits.passkey-code-failures-per-ip-per-minute=3"})
class PasswordlessAddressLimitIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        TestDatabase.execute("INSERT INTO system_settings (setting_key, setting_value, updated_at) VALUES ('passkey.login_allowed', 'true', NOW(3))");
    }

    @Test
    void anAddressThatGuessesTooOftenIsRefusedEvenWithTheRightCodeAndOthersAreNot() {
        Api guesser = new Api(mvc, accounts, hasher).from("203.0.113.90");
        MvcResult started = guesser.post("/v1/auth/passkey/start", null, null);
        String id = guesser.body(started).path("ceremonyId").asString();
        String code = guesser.body(started).path("userCode").asString();
        String wrong = code.startsWith("A") ? "BBBBBBBB" : "AAAAAAAA";
        // Guesses at ceremonies that do not exist count too: the address learns nothing from either kind.
        assertEquals(400, guesser.status(guesser.post("/v1/web/passkey/" + "A".repeat(43) + "/code", null, "{\"code\":\"" + wrong + "\"}")));
        assertEquals(400, guesser.status(guesser.post("/v1/web/passkey/" + id + "/code", null, "{\"code\":\"" + wrong + "\"}")));
        assertEquals(400, guesser.status(guesser.post("/v1/web/passkey/" + id + "/code", null, "{\"code\":\"" + wrong + "\"}")));

        MvcResult limited = guesser.post("/v1/web/passkey/" + id + "/code", null, "{\"code\":\"" + code + "\"}");
        assertEquals(429, guesser.status(limited), "the right code is refused while the address is over its allowance");
        assertNotNull(limited.getResponse().getHeader("Retry-After"));

        Api other = new Api(mvc, accounts, hasher).from("198.51.100.20");
        assertEquals(200, other.status(other.post("/v1/web/passkey/" + id + "/code", null, "{\"code\":\"" + code + "\"}")),
                "another address, with the right code, is not affected");
    }
}
