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

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * {@code vault.security.session-binding.allow-unbound-sensitive=false} (docs/LOGIN_V2_PLAN.md 6.4): an unbound session may still
 * do the ordinary things, but the sensitive actions and everything an administrator does are answered with
 * {@code 403 binding_required}. The same requests from a bound session go through.
 */
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = "vault.security.session-binding.allow-unbound-sensitive=false")
class SessionBindingStrictIT extends IntegrationTest {

    private static final String BINDING_REQUIRED = "{\"ok\":false,\"error\":\"binding_required\"}";

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("bob", "user");
    }

    private void assertBindingRequired(MvcResult result) {
        assertEquals(403, api.status(result), result.getRequest().getRequestURI() + " " + api.text(result));
        assertEquals(BINDING_REQUIRED, api.text(result));
    }

    private String bound(TestDpop install, String name) {
        MvcResult r = install.send(api, "POST", "/v1/auth/login", null,
                "{\"username\":\"" + name + "\",\"authKey\":\"" + api.authKey(name, Api.PASSWORD) + "\"}");
        assertEquals(200, api.status(r), api.text(r));
        return api.body(r).path("token").asString();
    }

    @Test
    void anUnboundSessionCannotDoAnyOfTheSensitiveThings() {
        String token = api.token("bob");
        String key = api.authKey("bob", Api.PASSWORD);
        String reauth = "{\"currentAuthKey\":\"" + key + "\"}";
        assertBindingRequired(api.post("/v2/auth/upgrade/begin", token, null));
        assertBindingRequired(api.post("/v2/auth/upgrade", token, "{\"currentAuthKey\":\"" + "A".repeat(43) + "\",\"publicKey\":\""
                + "A".repeat(43) + "\",\"challenge\":\"" + "A".repeat(43) + "\",\"signature\":\"" + "A".repeat(86) + "\"}"));
        assertBindingRequired(api.post("/v2/auth/reauth/begin", token, null));
        assertBindingRequired(api.post("/v1/auth/change-password", token, "{\"currentAuthKey\":\"" + key + "\",\"salt\":\"" + "A".repeat(22)
                + "\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1,\"newAuthKey\":\"" + "A".repeat(43) + "\"}"));
        assertBindingRequired(api.post("/v1/auth/change-username", token, "{\"newUsername\":\"robert\"}"));
        assertBindingRequired(api.post("/v1/account/email/change", token, reauth));
        assertBindingRequired(api.post("/v1/account/email/send-code", token, null));
        assertBindingRequired(api.post("/v1/account/mfa/totp/begin", token, reauth));
        assertBindingRequired(api.post("/v1/account/mfa/totp/disable", token, reauth));
        assertBindingRequired(api.post("/v1/account/mfa/recovery-codes", token, reauth));
        assertBindingRequired(api.post("/v1/account/mfa/passkeys/begin", token, reauth));
        assertBindingRequired(api.post("/v1/account/mfa/passwordless", token, "{\"enabled\":true,\"currentAuthKey\":\"" + key + "\"}"));
        assertBindingRequired(api.put("/v1/vault/slots", token, "{\"expectedRevision\":0,\"slots\":[]}"));
        assertBindingRequired(api.post("/v1/admin/switch-user", token, "{}"));
        assertBindingRequired(api.get("/v1/admin/users", token));
        assertEquals("0", V2Flow.one("SELECT failed_attempts FROM users WHERE username = 'bob'"), "refusing is not a failed password");
    }

    @Test
    void anUnboundSessionCanStillDoTheOrdinaryThings() {
        String token = api.token("bob");
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", token, null)));
        assertEquals(200, api.status(api.get("/v1/account/security", token)));
        assertEquals(200, api.status(api.get("/v1/vault/slots", token)));
        assertEquals(200, api.status(api.post("/v1/auth/logout", token, null)));
    }

    @Test
    void anUnboundAdministratorCannotDoAnythingEvenAnOrdinaryRequest() {
        String root = api.token("root");
        assertBindingRequired(api.post("/v1/auth/keepalive", root, null));
        assertBindingRequired(api.get("/v1/account/security", root));
        api.account("ada", "admin");
        assertBindingRequired(api.post("/v1/auth/keepalive", api.token("ada"), null));
    }

    @Test
    void aBoundSessionDoesTheSameThingsWithoutTrouble() {
        TestDpop install = new TestDpop();
        String token = bound(install, "bob");
        assertEquals(200, api.status(install.send(api, "POST", "/v2/auth/reauth/begin", token, null)));
        assertEquals(200, api.status(install.send(api, "POST", "/v2/auth/upgrade/begin", token, null)));
        assertEquals(200, api.status(install.send(api, "GET", "/v1/vault/slots", token, null)));

        TestDpop admin = new TestDpop();
        String root = bound(admin, "root");
        assertEquals(200, api.status(admin.send(api, "POST", "/v1/auth/keepalive", root, null)));
        assertEquals(200, api.status(admin.send(api, "GET", "/v1/admin/users", root, null)));
    }

    @Test
    void aBoundSessionIsNotTreatedLikeAnUnboundOneJustBecauseItsOwnerIsAnAdministrator() {
        TestDpop admin = new TestDpop();
        String root = bound(admin, "root");
        MvcResult r = admin.send(api, "POST", "/v1/admin/switch-user", root,
                "{\"targetUserId\":\"" + V2Flow.one("SELECT id FROM users WHERE username = 'bob'") + "\",\"currentAuthKey\":\""
                        + api.authKey("root", Api.PASSWORD) + "\"}");
        assertEquals(200, api.status(r), api.text(r));
    }
}
