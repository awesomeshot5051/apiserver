package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** With the old login switched off the old routes that create accounts with an auth hash are retired too; the v2 routes remain. */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.security.v1-login.enabled=false")
class RegisterV2ConfigIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
    }

    @Test
    void theOldRegistrationAndTheOldCreateUserAreRefusedAndNothingIsCreated() {
        MvcResult register = api.post("/v1/register", null, api.registerJson("newcomer", "newcomer-password-1"));
        assertEquals(404, api.status(register));
        assertEquals("{\"ok\":false,\"error\":\"not_found\"}", api.text(register));
        String session = sessionFor("root");
        assertEquals(404, api.status(api.post("/v1/users", session, api.registerJson("made", "made-password-12").replace("{", "{\"role\":\"USER\","))));
        assertEquals("0", net.englandtechnologies.vaultapi.support.TestDatabase.query("SELECT COUNT(*) FROM users WHERE username IN ('newcomer','made')").getFirst());
    }

    @Test
    void theV2RegistrationStillWorks() {
        MvcResult begin = api.post("/v2/auth/register/begin", null, "{\"username\":\"newcomer\"}");
        assertEquals(200, api.status(begin));
    }

    private static String sessionFor(String name) {
        String token = "B".repeat(43);
        try {
            byte[] hash = java.security.MessageDigest.getInstance("SHA-256").digest(token.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            net.englandtechnologies.vaultapi.support.TestDatabase.execute("INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, idle_expires_at, absolute_expires_at) "
                    + "SELECT UNHEX('" + java.util.HexFormat.of().formatHex(hash) + "'), id, NOW(3), NOW(3), NOW(3) + INTERVAL 15 MINUTE, NOW(3) + INTERVAL 12 HOUR "
                    + "FROM users WHERE username = '" + name + "'");
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        return token;
    }
}
