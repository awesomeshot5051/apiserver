package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Creating accounts, changing the password and renaming. The password never reaches the server in
 * any of these: the requests carry a salt, the Argon2 parameters and a derived key.
 */
@Testcontainers(disabledWithoutDocker = true)
class AccountsIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    String rootToken;
    String carolToken;
    String bobToken;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("carol", "admin");
        api.account("bob", "user");
        rootToken = api.token("root");
        carolToken = api.token("carol");
        bobToken = api.token("bob");
    }

    private String id(String username) {
        return TestDatabase.query("SELECT id FROM users WHERE username='" + username + "'").getFirst();
    }

    // ------------------------------------------------------------------ parameters

    @Test
    void theAccountParametersArePublicAndMatchTheConfiguration() {
        MvcResult r = api.get("/v1/kdf/defaults", null);
        assertEquals(200, api.status(r));
        assertEquals("{\"kdf\":\"argon2id\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}", api.text(r));
    }

    // ------------------------------------------------------------------ creating users

    @Test
    void anAdminCreatesAUserWhoMustChangeThePasswordAtFirstLogin() {
        MvcResult r = api.post("/v1/users", carolToken, api.newAccountJson("\"role\":\"USER\",", "dave", "dave-password-123"));
        assertEquals(200, api.status(r));
        assertEquals("USER", api.body(r).path("user").path("role").asString());
        assertEquals("1", TestDatabase.query("SELECT must_change_password FROM users WHERE username='dave'").getFirst());
        assertEquals("carol", TestDatabase.query("SELECT g.username FROM user_templates ut JOIN users g ON g.id = ut.granted_by "
                + "JOIN users u ON u.id = ut.user_id WHERE u.username='dave'").getFirst());
        assertTrue(api.body(api.loginResult("dave", "dave-password-123")).path("user").path("mustChangePassword").asBoolean());
    }

    @Test
    void theServerStoresAHashOfTheKeyNeverTheKeyItself() {
        String body = api.newAccountJson("\"role\":\"USER\",", "dave", "dave-password-123");
        api.post("/v1/users", carolToken, body);
        String stored = TestDatabase.query("SELECT auth_hash FROM users WHERE username='dave'").getFirst();
        assertTrue(stored.startsWith("$argon2id$"));
        String sentKey = body.replaceAll(".*\"authKey\":\"([^\"]+)\".*", "$1");
        assertTrue(!stored.contains(sentKey), "the stored hash must not contain the key that was sent");
    }

    @Test
    void anAdminMayCreateAnotherAdmin() {
        assertEquals(200, api.status(api.post("/v1/users", carolToken, api.newAccountJson("\"role\":\"ADMIN\",", "erin", "erin-password-123"))));
        assertEquals("ADMIN", api.body(api.loginResult("erin", "erin-password-123")).path("user").path("role").asString());
    }

    @Test
    void aStandardUserCannotCreateAnyone() {
        assertEquals(403, api.status(api.post("/v1/users", bobToken, api.newAccountJson("\"role\":\"USER\",", "dave", "dave-password-123"))));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM users WHERE username='dave'").getFirst());
    }

    @Test
    void evenAUserWhoWasGrantedTheCreatePermissionCannotCreateAnAdmin() {
        TestDatabase.execute("INSERT INTO user_attributes (user_id, attr_key, attr_value, granted_at) VALUES ('" + id("bob") + "', 'can.users.create', 'true', NOW())");
        assertEquals(200, api.status(api.post("/v1/users", bobToken, api.newAccountJson("\"role\":\"USER\",", "dave", "dave-password-123"))));
        MvcResult admin = api.post("/v1/users", bobToken, api.newAccountJson("\"role\":\"ADMIN\",", "erin", "erin-password-123"));
        assertEquals(403, api.status(admin));
    }

    @Test
    void aSuperAdminCanNeverBeCreatedThroughTheApi() {
        for (String role : new String[]{"SUPERADMIN", "superadmin", "ROOT", "", "null"}) {
            assertEquals(400, api.status(api.post("/v1/users", rootToken, api.newAccountJson("\"role\":\"" + role + "\",", "evil", "evil-password-123"))), role);
        }
        assertEquals(400, api.status(api.post("/v1/users", rootToken, api.newAccountJson("", "evil", "evil-password-123"))));
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM system_owner").getFirst());
    }

    @Test
    void anAccountCannotBeCreatedWithWeakKeyDerivationSettings() {
        String good = api.newAccountJson("\"role\":\"USER\",", "dave", "dave-password-123");
        assertEquals(400, api.status(api.post("/v1/users", carolToken, good.replace("\"iterations\":1", "\"iterations\":3"))));
        assertEquals(400, api.status(api.post("/v1/users", carolToken, good.replace("\"memoryKiB\":8192", "\"memoryKiB\":9000"))));
        assertEquals(400, api.status(api.post("/v1/users", carolToken, good.replace("\"parallelism\":1", "\"parallelism\":2"))));
    }

    @Test
    void malformedAccountFieldsAreRefused() {
        String good = api.newAccountJson("\"role\":\"USER\",", "dave", "dave-password-123");
        assertEquals(400, api.status(api.post("/v1/users", carolToken, good.replaceAll("\"salt\":\"[^\"]+\"", "\"salt\":\"AAEC\""))));
        assertEquals(400, api.status(api.post("/v1/users", carolToken, good.replaceAll("\"authKey\":\"[^\"]+\"", "\"authKey\":\"short\""))));
        assertEquals(400, api.status(api.post("/v1/users", carolToken, good.replace("\"username\":\"dave\"", "\"username\":\"d a\""))));
        assertEquals(400, api.status(api.post("/v1/users", carolToken, good.replace("\"displayName\":\"dave\"", "\"displayName\":\"" + "x".repeat(101) + "\""))));
    }

    @Test
    void duplicateUsernamesAreRefusedWhateverTheCase() {
        assertEquals(409, api.status(api.post("/v1/users", carolToken, api.newAccountJson("\"role\":\"USER\",", "BOB", "other-password-123"))));
    }

    @Test
    void anAccountCanBeCreatedDisabled() {
        assertEquals(200, api.status(api.post("/v1/users", carolToken, api.newAccountJson("\"role\":\"USER\",\"status\":\"DISABLED\",", "dave", "dave-password-123"))));
        assertEquals(401, api.status(api.loginResult("dave", "dave-password-123")));
        assertEquals(400, api.status(api.post("/v1/users", carolToken, api.newAccountJson("\"role\":\"USER\",\"status\":\"BANNED\",", "erin", "erin-password-123"))));
    }

    @Test
    void creatingAnAccountNeedsASession() {
        assertEquals(401, api.status(api.post("/v1/users", null, api.newAccountJson("\"role\":\"USER\",", "dave", "dave-password-123"))));
        assertEquals(401, api.status(api.post("/v1/users", "A".repeat(43), api.newAccountJson("\"role\":\"USER\",", "dave", "dave-password-123"))));
    }

    // ------------------------------------------------------------------ change password

    private String changeBody(String currentPassword, String newPassword) {
        String current = api.authKey("bob", currentPassword);
        String fresh = api.newAccountJson("", "x", newPassword);
        return "{\"currentAuthKey\":\"" + current + "\",\"salt\":\"" + fresh.replaceAll(".*\"salt\":\"([^\"]+)\".*", "$1")
                + "\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1,\"newAuthKey\":\""
                + fresh.replaceAll(".*\"authKey\":\"([^\"]+)\".*", "$1") + "\"}";
    }

    @Test
    void changingThePasswordReplacesTheCredentialsAndEndsTheOtherSessions() {
        String other = api.token("bob");
        assertEquals(200, api.status(api.post("/v1/auth/change-password", bobToken, changeBody(Api.PASSWORD, "a much better passphrase"))));
        assertEquals(401, api.status(api.loginResult("bob", Api.PASSWORD)), "the old password must stop working");
        assertEquals(200, api.status(api.loginResult("bob", "a much better passphrase")));
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", bobToken, null)), "the calling session stays valid");
        assertEquals(401, api.status(api.post("/v1/auth/keepalive", other, null)), "other sessions are revoked");
    }

    @Test
    void changingThePasswordClearsTheMustChangeFlag() {
        api.account("newbie", "user", "ACTIVE", true);
        String token = api.token("newbie");
        String current = api.authKey("newbie", Api.PASSWORD);
        String fresh = api.newAccountJson("", "x", "a fresh passphrase 99");
        String body = "{\"currentAuthKey\":\"" + current + "\",\"salt\":\"" + fresh.replaceAll(".*\"salt\":\"([^\"]+)\".*", "$1")
                + "\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1,\"newAuthKey\":\""
                + fresh.replaceAll(".*\"authKey\":\"([^\"]+)\".*", "$1") + "\"}";
        assertEquals(200, api.status(api.post("/v1/auth/change-password", token, body)));
        assertEquals(false, api.body(api.loginResult("newbie", "a fresh passphrase 99")).path("user").path("mustChangePassword").asBoolean());
    }

    @Test
    void aWrongCurrentPasswordIsRefusedAndCountsAsAFailedLogin() {
        MvcResult r = api.post("/v1/auth/change-password", bobToken, changeBody("not the password", "a much better passphrase"));
        assertEquals(401, api.status(r));
        assertEquals("{\"ok\":false,\"error\":\"invalid_credentials\"}", api.text(r));
        assertEquals("1", TestDatabase.query("SELECT failed_attempts FROM users WHERE username='bob'").getFirst());
        assertEquals(200, api.status(api.loginResult("bob", Api.PASSWORD)), "the real password still works");
    }

    @Test
    void guessingThePasswordThroughAValidSessionLocksTheAccount() {
        for (int i = 0; i < 5; i++) {
            api.post("/v1/auth/change-password", bobToken, changeBody("wrong guess " + i, "a much better passphrase"));
        }
        assertEquals(401, api.status(api.loginResult("bob", Api.PASSWORD)));
    }

    @Test
    void theNewKeyMustUseTheServersParameters() {
        String body = changeBody(Api.PASSWORD, "a much better passphrase").replace("\"iterations\":1", "\"iterations\":2");
        assertEquals(400, api.status(api.post("/v1/auth/change-password", bobToken, body)));
    }

    @Test
    void changingThePasswordNeedsASession() {
        assertEquals(401, api.status(api.post("/v1/auth/change-password", null, changeBody(Api.PASSWORD, "a much better passphrase"))));
    }

    // ------------------------------------------------------------------ change username

    @Test
    void aUserCanRenameThemselvesAndKeepsTheirSession() {
        MvcResult r = api.post("/v1/auth/change-username", bobToken, "{\"newUsername\":\"Robert\"}");
        assertEquals(200, api.status(r));
        assertEquals("robert", api.body(r).path("username").asString());
        assertEquals(200, api.status(api.loginResult("robert", Api.PASSWORD)));
        assertEquals(401, api.status(api.loginResult("bob", Api.PASSWORD)));
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", bobToken, null)));
    }

    @Test
    void renamingToATakenOrInvalidNameIsRefused() {
        assertEquals(409, api.status(api.post("/v1/auth/change-username", bobToken, "{\"newUsername\":\"CAROL\"}")));
        assertEquals(400, api.status(api.post("/v1/auth/change-username", bobToken, "{\"newUsername\":\"a b\"}")));
        assertEquals(400, api.status(api.post("/v1/auth/change-username", bobToken, "{\"newUsername\":\"ab\"}")));
        assertEquals(400, api.status(api.post("/v1/auth/change-username", bobToken, "{}")));
    }

    @Test
    void renamingKeepsTheAccountsPasswordWorking() {
        // The salt is independent of the username, so a rename must not break sign-in.
        api.post("/v1/auth/change-username", bobToken, "{\"newUsername\":\"robert\"}");
        JsonNode login = api.login("robert");
        assertEquals("robert", login.path("user").path("username").asString());
    }
}
