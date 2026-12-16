package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** With the old login switched off, the deprecated routes with a name in the address are gone and the body routes remain. */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.security.v1-login.enabled=false")
class AdminNameRoutesV1OffIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;

    /** A session made directly in the database, because there is no v1 login to get one from. */
    private static String sessionFor(String name) throws Exception {
        String token = "A".repeat(43);
        byte[] hash = java.security.MessageDigest.getInstance("SHA-256").digest(token.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        TestDatabase.execute("INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, idle_expires_at, absolute_expires_at) "
                + "SELECT UNHEX('" + java.util.HexFormat.of().formatHex(hash) + "'), id, NOW(3), NOW(3), NOW(3) + INTERVAL 15 MINUTE, NOW(3) + INTERVAL 12 HOUR "
                + "FROM users WHERE username = '" + name + "'");
        return token;
    }

    @Test
    void theOldRoutesAnswerNotFoundAndTheNewOnesStillWork() throws Exception {
        Api api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        String root = sessionFor("root");
        assertEquals(404, api.status(api.get("/v1/admin/access/templates/user", root)));
        assertEquals(404, api.status(api.put("/v1/admin/access/templates/user", root, "{\"granted\":[]}")));
        assertEquals(200, api.status(api.post("/v1/admin/access/templates/get", root, "{\"name\":\"user\"}")));
    }
}
