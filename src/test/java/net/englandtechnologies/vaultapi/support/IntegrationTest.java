package net.englandtechnologies.vaultapi.support;

import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.security.SecureRandom;
import java.util.Base64;

/**
 * Base class for tests that run the whole application against the real database through MockMvc
 * (no network, but every filter, controller, service and SQL statement is the real one). The
 * defaults (cheap Argon2, high rate limits) are in {@code application-it.yaml}; a test class can
 * override single values with {@code @TestPropertySource}.
 *
 * <p>Needs Docker. Without it these tests are skipped.</p>
 */
@SpringBootTest
@ActiveProfiles("it")
@AutoConfigureMockMvc
public abstract class IntegrationTest {

    @DynamicPropertySource
    static void connect(DynamicPropertyRegistry registry) {
        registry.add("vault.database.url", TestDatabase::url);
        registry.add("vault.database.username", () -> TestDatabase.APP_USER);
        registry.add("vault.database.password", () -> TestDatabase.APP_PASSWORD);
        registry.add("vault.security.server-secret", IntegrationTest::secret);
        registry.add("spring.ssl.bundle.pem.api-tls.keystore.certificate",
                () -> "file:" + TestTls.directory().resolve("fullchain.pem"));
        registry.add("spring.ssl.bundle.pem.api-tls.keystore.private-key",
                () -> "file:" + TestTls.directory().resolve("privkey.pem"));
    }

    private static String secret() {
        byte[] bytes = new byte[48];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    @Autowired
    protected MockMvc mvc;

    @BeforeEach
    void cleanDatabase() {
        TestDatabase.reset();
    }
}
