package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Behind a Cloudflare tunnel every request arrives from the tunnel process. The real client address
 * (for rate limits and audit rows) may only come from the tunnel's header when the peer is a
 * configured proxy. The limit is lowered to 3 logins per minute per address to make the buckets visible.
 */
@Testcontainers(disabledWithoutDocker = true)
class ProxyIT {

    private static final String BAD_LOGIN = "{\"username\":\"nobody\",\"authKey\":\"" + "A".repeat(43) + "\"}";

    @Testcontainers(disabledWithoutDocker = true)
    @TestPropertySource(properties = {"vault.proxy.trusted-addresses=127.0.0.1,::1", "vault.limits.login-per-ip-per-minute=3"})
    static class Trusted extends IntegrationTest {
        @Autowired AccountRepository accounts;
        @Autowired ServerHasher hasher;
        Api api;

        @BeforeEach
        void setUp() {
            api = new Api(mvc, accounts, hasher);
        }

        @Test
        void eachRealClientBehindTheTunnelGetsItsOwnRateLimit() {
            String busy = Api.freshAddress();
            String other = Api.freshAddress();
            for (int i = 0; i < 3; i++) {
                assertEquals(401, api.status(api.postWithHeader("/v1/auth/login", BAD_LOGIN, "CF-Connecting-IP", busy)));
            }
            assertEquals(429, api.status(api.postWithHeader("/v1/auth/login", BAD_LOGIN, "CF-Connecting-IP", busy)));
            assertEquals(401, api.status(api.postWithHeader("/v1/auth/login", BAD_LOGIN, "CF-Connecting-IP", other)),
                    "another user behind the same tunnel must not be locked out");
        }

        @Test
        void theRealAddressIsWhatTheAuditTrailRecords() {
            String real = Api.freshAddress();
            api.postWithHeader("/v1/auth/login", BAD_LOGIN, "CF-Connecting-IP", real);
            assertEquals(real, TestDatabase.query("SELECT source_ip FROM login_attempts").getFirst());
        }

        @Test
        void aGarbageHeaderFallsBackToThePeerAddress() {
            api.postWithHeader("/v1/auth/login", BAD_LOGIN, "CF-Connecting-IP", "not.an.address");
            assertEquals("127.0.0.1", TestDatabase.query("SELECT source_ip FROM login_attempts").getFirst());
        }

        @Test
        void aPeerThatIsNotTheTunnelCannotChooseItsAddress() {
            api.from(Api.freshAddress());
            java.util.List<String> forged = new java.util.ArrayList<>();
            for (int i = 0; i < 3; i++) {
                forged.add(Api.freshAddress());
                api.postWithHeader("/v1/auth/login", BAD_LOGIN, "CF-Connecting-IP", forged.getLast());
            }
            String last = Api.freshAddress();
            MvcResult r = api.postWithHeader("/v1/auth/login", BAD_LOGIN, "CF-Connecting-IP", last);
            assertEquals(429, api.status(r), "forged addresses must all count against the real peer");
            for (String f : forged) {
                assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM login_attempts WHERE source_ip = '" + f + "'").getFirst());
            }
        }
    }

    @Testcontainers(disabledWithoutDocker = true)
    @TestPropertySource(properties = {"vault.limits.login-per-ip-per-minute=3"})
    static class NothingTrusted extends IntegrationTest {
        @Autowired AccountRepository accounts;
        @Autowired ServerHasher hasher;
        Api api;

        @BeforeEach
        void setUp() {
            api = new Api(mvc, accounts, hasher);
        }

        @Test
        void byDefaultTheHeaderIsIgnoredEntirely() {
            api.from(Api.freshAddress());
            java.util.List<String> forged = new java.util.ArrayList<>();
            for (int i = 0; i < 3; i++) {
                forged.add(Api.freshAddress());
                api.postWithHeader("/v1/auth/login", BAD_LOGIN, "CF-Connecting-IP", forged.getLast());
            }
            assertEquals(429, api.status(api.postWithHeader("/v1/auth/login", BAD_LOGIN, "CF-Connecting-IP", Api.freshAddress())));
            for (String f : forged) {
                assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM login_attempts WHERE source_ip = '" + f + "'").getFirst());
            }
        }

        @Test
        void xForwardedForIsNeverTrusted() {
            api.from(Api.freshAddress());
            for (int i = 0; i < 3; i++) {
                api.postWithHeader("/v1/auth/login", BAD_LOGIN, "X-Forwarded-For", Api.freshAddress());
            }
            assertEquals(429, api.status(api.postWithHeader("/v1/auth/login", BAD_LOGIN, "X-Forwarded-For", Api.freshAddress())));
        }
    }
}
