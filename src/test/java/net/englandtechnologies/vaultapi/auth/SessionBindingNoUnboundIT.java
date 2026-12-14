package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.LoginTranscript.Purpose;
import net.englandtechnologies.vaultapi.auth.V2Flow.V2User;
import net.englandtechnologies.vaultapi.sessionBinding.TestDpop;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;

import java.security.MessageDigest;
import java.util.HexFormat;

import static net.englandtechnologies.vaultapi.auth.V2Flow.INVALID;
import static net.englandtechnologies.vaultapi.auth.V2Flow.b64;
import static net.englandtechnologies.vaultapi.auth.V2Flow.one;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * {@code vault.security.session-binding.allow-unbound=false}: no session is made without an install key, and a session made
 * earlier without one stops working. Wrong credentials are still the uniform {@code 401}: only someone who got the credentials
 * right is told that a key is missing, and they could simply send one.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.security.session-binding.allow-unbound=false")
class SessionBindingNoUnboundIT extends IntegrationTest {

    private static final String BINDING_REQUIRED = "{\"ok\":false,\"error\":\"binding_required\"}";

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    V2Flow flow;
    V2User alice;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        flow = new V2Flow(api);
        api.superAdmin("root");
        api.account("bob", "user");
        alice = flow.v2Account("alice");
    }

    private String loginBody(String name) {
        return "{\"username\":\"" + name + "\",\"authKey\":\"" + api.authKey(name, Api.PASSWORD) + "\"}";
    }

    @Test
    void aV1LoginWithoutAKeyIsRefusedAndWithOneItWorks() {
        MvcResult none = api.post("/v1/auth/login", null, loginBody("bob"));
        assertEquals(403, api.status(none), api.text(none));
        assertEquals(BINDING_REQUIRED, api.text(none));
        assertEquals("0", one("SELECT COUNT(*) FROM sessions"));
        assertEquals("0", one("SELECT failed_attempts FROM users WHERE username = 'bob'"));

        TestDpop install = new TestDpop();
        MvcResult ok = install.send(api, "POST", "/v1/auth/login", null, loginBody("bob"));
        assertEquals(200, api.status(ok), api.text(ok));
        assertEquals(install.thumbprint(), one("SELECT install_id FROM sessions"));
    }

    @Test
    void wrongCredentialsAreStillTheUniformAnswerWithOrWithoutAKey() {
        String wrong = "{\"username\":\"bob\",\"authKey\":\"" + "A".repeat(43) + "\"}";
        MvcResult bare = api.post("/v1/auth/login", null, wrong);
        assertEquals(401, api.status(bare));
        assertEquals(INVALID, api.text(bare));
        MvcResult unknown = api.post("/v1/auth/login", null, "{\"username\":\"nobody\",\"authKey\":\"" + "A".repeat(43) + "\"}");
        assertEquals(INVALID, api.text(unknown));
        MvcResult keyed = new TestDpop().send(api, "POST", "/v1/auth/login", null, wrong);
        assertEquals(401, api.status(keyed));
        assertEquals(INVALID, api.text(keyed));
    }

    @Test
    void aV2LoginWithoutAKeyIsRefusedAndWithOneItWorks() {
        JsonNode begin = flow.begin("alice");
        byte[] signature = alice.key().sign(V2Flow.transcript(Purpose.LOGIN, begin, alice.publicKey(), "").encode());
        MvcResult none = flow.loginWith("alice", begin, signature);
        assertEquals(403, api.status(none), api.text(none));
        assertEquals(BINDING_REQUIRED, api.text(none));
        assertEquals("0", one("SELECT COUNT(*) FROM sessions"));

        TestDpop install = new TestDpop();
        JsonNode second = flow.begin("alice");
        String body = "{\"username\":\"alice\",\"challenge\":\"" + second.path("challenge").asString() + "\",\"signature\":\""
                + b64(alice.key().sign(V2Flow.transcript(Purpose.LOGIN, second, alice.publicKey(), install.thumbprint()).encode())) + "\"}";
        MvcResult ok = install.send(api, "POST", "/v2/auth/login", null, body);
        assertEquals(200, api.status(ok), api.text(ok));
        assertEquals(install.thumbprint(), one("SELECT install_id FROM sessions"));
    }

    @Test
    void aSessionMadeBeforeTheSwitchWasFlippedStopsWorking() throws Exception {
        String token = "A".repeat(43);
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(token.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        TestDatabase.execute("INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, idle_expires_at, absolute_expires_at) "
                + "SELECT UNHEX('" + HexFormat.of().formatHex(hash) + "'), id, NOW(3), NOW(3), NOW(3) + INTERVAL 15 MINUTE, NOW(3) + INTERVAL 12 HOUR "
                + "FROM users WHERE username = 'bob'");
        MvcResult r = api.post("/v1/auth/keepalive", token, null);
        assertEquals(403, api.status(r), api.text(r));
        assertEquals(BINDING_REQUIRED, api.text(r));
    }
}
