package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.sessionBinding.TestDpop;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * No {@code vault.security.public-origin}: session binding is off, and so are the v2 endpoints, which answer 404 as a server
 * that has never heard of them (the same as when the server id is missing). A login that could not be bound is not offered. The
 * v1 login and Bearer sessions are exactly what they were, and nothing about DPoP is looked at.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.security.public-origin=")
class BindingOffIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.account("bob", "user");
    }

    @Test
    void theV2EndpointsAnswerNotFoundWithoutAPublicOrigin() {
        for (String path : new String[]{"/v2/auth/begin", "/v2/auth/login", "/v2/auth/upgrade"}) {
            MvcResult r = api.post(path, null, "{\"username\":\"bob\",\"schemes\":[\"sig\"]}");
            assertEquals(404, api.status(r), path);
            assertEquals("{\"ok\":false,\"error\":\"not_found\"}", api.text(r), path);
        }
        String token = api.token("bob");
        assertEquals(404, api.status(api.post("/v2/auth/reauth/begin", token, null)));
        assertEquals(404, api.status(api.post("/v2/auth/upgrade/begin", token, null)));
    }

    @Test
    void noNonceIsHandedOutAndNoProofIsLookedAt() {
        MvcResult health = api.get("/v1/health", null);
        assertNull(health.getResponse().getHeader("DPoP-Nonce"));
        // A junk DPoP header on a v1 login changes nothing, and the session is an unbound Bearer one.
        MvcResult login = api.exchange("POST", "/v1/auth/login", Map.of("DPoP", "junk"),
                "{\"username\":\"bob\",\"authKey\":\"" + api.authKey("bob", Api.PASSWORD) + "\"}");
        assertEquals(200, api.status(login), api.text(login));
        String token = api.body(login).path("token").asString();
        assertNull(V2Flow.one("SELECT install_id FROM sessions"));
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", token, null)));
    }

    @Test
    void theDpopSchemeIsNotAnAuthorizationScheme() {
        String token = api.token("bob");
        TestDpop install = new TestDpop();
        MvcResult r = api.exchange("POST", "/v1/auth/keepalive", Map.of("Authorization", "DPoP " + token,
                "DPoP", install.proof("POST", "/v1/auth/keepalive", token, null)), null);
        assertEquals(401, api.status(r));
        assertEquals("{\"ok\":false,\"error\":\"invalid_session\"}", api.text(r));
    }
}
