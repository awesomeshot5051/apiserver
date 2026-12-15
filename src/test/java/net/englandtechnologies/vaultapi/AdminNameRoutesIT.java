package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.sessionBinding.TestDpop;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Permission sets and permissions named in the body (the routes that replace the ones with a name in the address), including under an
 * install-key-bound session, where the address is part of what is signed and so must never need percent-encoding.
 */
@Testcontainers(disabledWithoutDocker = true)
class AdminNameRoutesIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    TestDpop key;
    String root;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        key = new TestDpop();
        MvcResult login = key.send(api, "POST", "/v1/auth/login", null,
                "{\"username\":\"root\",\"authKey\":\"" + api.authKey("root", Api.PASSWORD) + "\"}");
        assertEquals(200, api.status(login), api.text(login));
        root = api.body(login).path("token").asString();
    }

    private MvcResult bound(String method, String path, String body) {
        return key.send(api, method, path, root, body);
    }

    @Test
    void aSetWithASpaceInItsNameIsReadChangedAndDeletedByNameUnderABoundSession() {
        assertEquals(200, api.status(bound("POST", "/v1/admin/access/templates", "{\"name\":\"Read only\",\"granted\":[\"can.files.manage\"]}")));

        MvcResult read = bound("POST", "/v1/admin/access/templates/get", "{\"name\":\"Read only\"}");
        assertEquals(200, api.status(read), api.text(read));
        assertTrue(api.text(read).contains("can.files.manage"));

        assertEquals(200, api.status(bound("POST", "/v1/admin/access/templates/update", "{\"name\":\"Read only\",\"granted\":[\"can.settings.use\"]}")));
        JsonNode after = api.body(bound("POST", "/v1/admin/access/templates/get", "{\"name\":\"Read only\"}")).path("attributes");
        boolean settings = false;
        boolean files = false;
        for (JsonNode a : after) {
            if (a.path("key").asString().equals("can.settings.use")) {
                settings = a.path("granted").asBoolean();
            }
            if (a.path("key").asString().equals("can.files.manage")) {
                files = a.path("granted").asBoolean();
            }
        }
        assertTrue(settings && !files, "the update replaced the grants: " + after);

        assertEquals(200, api.status(bound("POST", "/v1/admin/access/templates/delete", "{\"name\":\"Read only\"}")));
        assertEquals(400, api.status(bound("POST", "/v1/admin/access/templates/get", "{\"name\":\"Read only\"}")), "it is gone");
    }

    @Test
    void aNonAsciiNameTravelsInTheBodyUnderABoundSessionAndTheServersOwnRulesAnswerNotTheBinding() {
        // The server's rules for set names are ASCII letters, digits, space, underscore and hyphen, so such a set cannot exist: the
        // point here is that the request reaches the rule (400, bad request) instead of failing in the binding (401) or the routing (404).
        for (String name : new String[]{"Zoë", "レポート", "a/b", "a%20b", "a?b#c"}) {
            String json = "{\"name\":\"" + name + "\"}";
            assertEquals(400, api.status(bound("POST", "/v1/admin/access/templates/get", json)), name);
            assertEquals(400, api.status(bound("POST", "/v1/admin/access/templates/delete", json)), name);
            assertEquals(400, api.status(bound("POST", "/v1/admin/access/templates/update", "{\"name\":\"" + name + "\",\"granted\":[]}")), name);
        }
        assertEquals(400, api.status(bound("POST", "/v1/admin/access/permissions/delete", "{\"action\":\"Zoë déjà\"}")));
    }

    @Test
    void aCustomPermissionIsDeletedByNameInTheBody() {
        assertEquals(200, api.status(bound("POST", "/v1/admin/access/permissions", "{\"action\":\"reports.view\",\"description\":\"View reports\"}")));
        assertEquals(200, api.status(bound("POST", "/v1/admin/access/permissions/delete", "{\"action\":\"reports.view\"}")));
        assertEquals(400, api.status(bound("POST", "/v1/admin/access/permissions/delete", "{\"action\":\"reports.view\"}")), "already gone");
    }

    @Test
    void theNewRoutesNeedTheSameRightsAsTheOldOnes() {
        api.account("bob", "user");
        String bob = api.token("bob");
        assertEquals(403, api.status(api.post("/v1/admin/access/templates/get", bob, "{\"name\":\"user\"}")));
        assertEquals(403, api.status(api.post("/v1/admin/access/templates/update", bob, "{\"name\":\"user\",\"granted\":[]}")));
        assertEquals(403, api.status(api.post("/v1/admin/access/templates/delete", bob, "{\"name\":\"user\"}")));
        assertEquals(403, api.status(api.post("/v1/admin/access/permissions/delete", bob, "{\"action\":\"x.y\"}")));
        assertEquals(401, api.status(api.post("/v1/admin/access/templates/get", null, "{\"name\":\"user\"}")));
        assertEquals(400, api.status(bound("POST", "/v1/admin/access/templates/get", "{}")));
        assertEquals(400, api.status(bound("POST", "/v1/admin/access/templates/get", "{\"name\":null}")));
    }

    @Test
    void theOldRoutesStillWorkAndSayTheyAreDeprecated() {
        String plain = api.token("root");
        MvcResult old = api.get("/v1/admin/access/templates/user", plain);
        assertEquals(200, api.status(old));
        assertEquals("true", old.getResponse().getHeader("Deprecation"));
        assertEquals(200, api.status(api.put("/v1/admin/access/templates/user", plain, "{\"granted\":[\"can.files.manage\"]}")));
        assertEquals("true", api.put("/v1/admin/access/templates/user", plain, "{\"granted\":[\"can.files.manage\"]}").getResponse().getHeader("Deprecation"));
        assertEquals(null, api.post("/v1/admin/access/templates/get", plain, "{\"name\":\"user\"}").getResponse().getHeader("Deprecation"),
                "the new routes are not deprecated");
    }
}
