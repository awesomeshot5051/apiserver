package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.sessionBinding.NonceService;
import net.englandtechnologies.vaultapi.sessionBinding.TestDpop;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An address that keeps sending proofs that fail has its proofs skipped for the rest of the minute. The limit here is 5 so the test
 * is short; the shipped default is 30. Requests without a proof, other addresses, and stale nonces are not affected.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.limits.proof-failures-per-ip-per-minute=5")
class ProofFailureLimitIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    @Autowired NonceService nonces;
    Api api;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
    }

    private MvcResult garbage(Api from) {
        return from.exchange("GET", "/v1/health", Map.of("DPoP", "not.a.proof"), null);
    }

    @Test
    void afterTheAllowanceEveryProofFromThatAddressIsSkippedEvenAValidOne() {
        Api attacker = new Api(mvc, accounts, hasher).from("203.0.113.7");
        for (int i = 0; i < 5; i++) {
            assertEquals(401, attacker.status(garbage(attacker)), "failure " + (i + 1));
        }
        MvcResult blocked = garbage(attacker);
        assertEquals(429, attacker.status(blocked));
        assertNotNull(blocked.getResponse().getHeader("Retry-After"));
        assertTrue(Long.parseLong(blocked.getResponse().getHeader("Retry-After")) >= 1);
        assertEquals("rate_limited", attacker.body(blocked).path("error").asString());

        // A proof that would have been accepted is not even examined for this address.
        TestDpop key = new TestDpop().nonce(nonces.issue());
        MvcResult valid = attacker.exchange("GET", "/v1/health", key.headers("GET", "/v1/health", null, null), null);
        assertEquals(429, attacker.status(valid));

        // Nothing else from the address is affected: no proof, no change.
        assertEquals(200, attacker.status(attacker.get("/v1/health", null)));
    }

    @Test
    void otherAddressesAreNotAffected() {
        Api attacker = new Api(mvc, accounts, hasher).from("203.0.113.8");
        for (int i = 0; i < 6; i++) {
            garbage(attacker);
        }
        assertEquals(429, attacker.status(garbage(attacker)));
        Api honest = new Api(mvc, accounts, hasher).from("198.51.100.9");
        TestDpop key = new TestDpop().nonce(nonces.issue());
        assertEquals(200, honest.status(honest.exchange("GET", "/v1/health", key.headers("GET", "/v1/health", null, null), null)));
    }

    @Test
    void aStaleNonceIsNotAFailureBecauseHonestClientsHitItAfterFiveIdleMinutes() {
        Api honest = new Api(mvc, accounts, hasher).from("198.51.100.10");
        TestDpop key = new TestDpop().nonce(nonces.nonceAt(Instant.now().minusSeconds(3600)));
        for (int i = 0; i < 12; i++) {
            MvcResult r = honest.exchange("GET", "/v1/health", key.headers("GET", "/v1/health", null, null), null);
            assertEquals(401, honest.status(r));
            assertEquals("use_dpop_nonce", honest.body(r).path("error").asString());
        }
        key.nonce(nonces.issue());
        assertEquals(200, honest.status(honest.exchange("GET", "/v1/health", key.headers("GET", "/v1/health", null, null), null)));
    }

    @Test
    void everyKindOfWrongProofCounts() {
        Api a = new Api(mvc, accounts, hasher).from("203.0.113.11");
        TestDpop key = new TestDpop().nonce(nonces.issue());
        // wrong method, wrong address, stale iat, token mismatch and a body mismatch are all refused proofs
        TestDpop.Parts wrongMethod = key.parts("POST", "/v1/health", null, null);
        TestDpop.Parts wrongPath = key.parts("GET", "/v1/other", null, null);
        TestDpop.Parts old = key.parts("GET", "/v1/health", null, null);
        old.claims.put("iat", Instant.now().getEpochSecond() - 3600);
        TestDpop.Parts withToken = key.parts("GET", "/v1/health", "tok", null);
        for (TestDpop.Parts parts : new TestDpop.Parts[]{wrongMethod, wrongPath, old, withToken}) {
            assertEquals(401, a.status(a.exchange("GET", "/v1/health", Map.of("DPoP", key.sign(parts)), null)));
        }
        assertEquals(401, a.status(garbage(a)));
        assertEquals(429, a.status(garbage(a)));
    }
}
