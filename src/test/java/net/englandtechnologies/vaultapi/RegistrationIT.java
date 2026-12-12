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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Self-registration: off by default, switched on by the SuperAdmin only, and even then it can only
 * ever create a standard user. In APPROVAL mode the account waits for an admin; in OPEN mode it is
 * active at once.
 */
@Testcontainers(disabledWithoutDocker = true)
class RegistrationIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    String root;
    String carol;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("carol", "admin");
        api.account("bob", "user");
        root = api.token("root");
        carol = api.token("carol");
    }

    private MvcResult setMode(String token, String mode) {
        return api.put("/v1/system/registration", token, "{\"mode\":\"" + mode + "\"}");
    }

    private MvcResult register(String username, String password) {
        return api.post("/v1/register", null, api.registerJson(username, password));
    }

    private String status(String username) {
        return TestDatabase.query("SELECT status FROM users WHERE username='" + username + "'").getFirst();
    }

    // ------------------------------------------------------------------ the switch

    @Test
    void registrationIsClosedByDefault() {
        assertEquals("DISABLED", api.body(api.get("/v1/registration/status", null)).path("mode").asString());
        MvcResult r = register("newcomer", "newcomer-password-1");
        assertEquals(403, api.status(r));
        assertEquals("{\"ok\":false,\"error\":\"registration_closed\"}", api.text(r));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM users WHERE username='newcomer'").getFirst());
    }

    @Test
    void theStatusIsPublicAndCarriesThePasswordPolicy() {
        MvcResult r = api.get("/v1/registration/status", null);
        assertEquals(200, api.status(r));
        JsonNode body = api.body(r);
        assertEquals(12, body.path("policy").path("minLength").asInt());
        assertTrue(body.path("policy").has("requireUppercase"));
    }

    @Test
    void onlyTheSuperAdminSwitchesItOnOrOff() {
        assertEquals(401, api.status(setMode(null, "OPEN")));
        assertEquals(403, api.status(setMode(api.token("bob"), "OPEN")));
        assertEquals(403, api.status(setMode(carol, "OPEN")), "an admin is not enough");
        assertEquals("DISABLED", api.body(api.get("/v1/registration/status", null)).path("mode").asString());
        assertEquals(200, api.status(setMode(root, "APPROVAL")));
        assertEquals("APPROVAL", api.body(api.get("/v1/registration/status", null)).path("mode").asString());
        assertEquals(200, api.status(setMode(root, "DISABLED")));
        assertEquals(403, api.status(register("late", "late-password-123")), "switching it off closes it again");
    }

    @Test
    void anUnknownModeIsRefused() {
        for (String bad : new String[]{"open", "ALL", "", "null"}) {
            assertEquals(400, api.status(setMode(root, bad)), bad);
        }
        assertEquals("DISABLED", api.body(api.get("/v1/registration/status", null)).path("mode").asString());
    }

    // ------------------------------------------------------------------ open registration

    @Test
    void whenOpenANewAccountIsActiveAtOnceAndIsAStandardUser() {
        setMode(root, "OPEN");
        MvcResult r = register("newcomer", "newcomer-password-1");
        assertEquals(200, api.status(r));
        assertEquals("ACTIVE", api.body(r).path("status").asString());
        JsonNode login = api.body(api.loginResult("newcomer", "newcomer-password-1"));
        assertEquals("USER", login.path("user").path("role").asString());
        assertFalse(login.path("user").path("mustChangePassword").asBoolean(), "they chose the password themselves");
        assertFalse(login.path("allowedActions").toString().contains("users.create"));
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM user_templates ut JOIN attribute_templates t ON t.id=ut.template_id "
                + "JOIN users u ON u.id=ut.user_id WHERE u.username='newcomer' AND t.name='user'").getFirst());
    }

    @Test
    void aRoleInTheRequestIsIgnoredSoRegistrationNeverMakesAnAdmin() {
        setMode(root, "OPEN");
        String body = api.newAccountJson("\"role\":\"ADMIN\",\"template\":\"admin\",\"email\":\"sneaky@example.com\",", "sneaky", "sneaky-password-123");
        assertEquals(200, api.status(api.post("/v1/register", null, body)));
        assertEquals("USER", api.body(api.loginResult("sneaky", "sneaky-password-123")).path("user").path("role").asString());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM system_owner so JOIN users u ON u.id=so.user_id WHERE u.username='sneaky'").getFirst());
    }

    // ------------------------------------------------------------------ approval

    @Test
    void whenApprovalIsNeededTheAccountWaitsAndCannotSignInUntilAnAdminApproves() {
        setMode(root, "APPROVAL");
        MvcResult r = register("newcomer", "newcomer-password-1");
        assertEquals(200, api.status(r));
        assertEquals("PENDING", api.body(r).path("status").asString());
        assertEquals("PENDING", status("newcomer"));

        MvcResult refused = api.loginResult("newcomer", "newcomer-password-1");
        assertEquals(401, api.status(refused));
        assertEquals("{\"ok\":false,\"error\":\"invalid_credentials\"}", api.text(refused), "the answer reveals nothing");

        assertEquals(200, api.status(api.patch("/v1/admin/users/" + id("newcomer"), carol, "{\"status\":\"ACTIVE\"}")));
        assertEquals(200, api.status(api.loginResult("newcomer", "newcomer-password-1")));
    }

    @Test
    void everyAdminIsToldAboutAWaitingAccount() {
        setMode(root, "APPROVAL");
        register("newcomer", "newcomer-password-1");
        for (String admin : new String[]{"root", "carol"}) {
            JsonNode messages = api.body(api.post("/v1/account/messages/take", api.token(admin), null)).path("messages");
            assertEquals(1, messages.size(), admin);
            assertEquals("newcomer has registered and is waiting for approval.", messages.get(0).path("body").asString());
        }
        assertEquals(0, api.body(api.post("/v1/account/messages/take", api.token("bob"), null)).path("messages").size());
    }

    @Test
    void adminsSeeTheWaitingAccountAndCanRefuseItByDeletingIt() {
        setMode(root, "APPROVAL");
        register("newcomer", "newcomer-password-1");
        String status = null;
        for (JsonNode u : api.body(api.get("/v1/admin/users", carol)).path("users")) {
            if (u.path("username").asString().equals("newcomer")) status = u.path("status").asString();
        }
        assertEquals("PENDING", status);
        assertEquals(200, api.status(api.delete("/v1/admin/users/" + id("newcomer"), carol)));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM users WHERE username='newcomer'").getFirst());
    }

    @Test
    void aWaitingAccountCannotBeSwitchedTo() {
        setMode(root, "APPROVAL");
        register("newcomer", "newcomer-password-1");
        String body = "{\"targetUserId\":\"" + id("newcomer") + "\",\"currentAuthKey\":\"" + api.authKey("root", Api.PASSWORD) + "\"}";
        assertEquals(400, api.status(api.post("/v1/admin/switch-user", root, body)));
    }

    @Test
    void theNumberOfWaitingAccountsIsCapped() {
        setMode(root, "APPROVAL");
        TestDatabase.execute("INSERT INTO users (id, username, display_name, kdf_salt, kdf_iterations, kdf_memory_kib, kdf_parallelism, auth_hash, status, created_at, updated_at) "
                + "SELECT UUID(), CONCAT('pending', seq), 'x', RANDOM_BYTES(16), 1, 8192, 1, 'x', 'PENDING', NOW(), NOW() FROM seq_1_to_200");
        assertEquals(403, api.status(register("onetoomany", "onetoomany-password-1")));
        setMode(root, "OPEN");
        assertEquals(200, api.status(register("onetoomany", "onetoomany-password-1")), "the cap only applies to waiting accounts");
    }

    // ------------------------------------------------------------------ input rules

    @Test
    void usernamesCannotBeTakenOrImitateStaff() {
        setMode(root, "OPEN");
        assertEquals(409, api.status(register("bob", "another-password-123")), "already exists");
        assertEquals(409, api.status(register("BOB", "another-password-123")), "ignoring case");
        for (String reserved : new String[]{"admin", "Administrator", "ROOT", "superadmin", "system", "support", "etvaultguard"}) {
            assertEquals(409, api.status(register(reserved, "another-password-123")), reserved);
        }
        assertEquals(400, api.status(register("a b", "another-password-123")));
        assertEquals(400, api.status(register("ab", "another-password-123")));
    }

    @Test
    void weakKeyDerivationSettingsAndMalformedFieldsAreRefused() {
        setMode(root, "OPEN");
        String good = api.registerJson("newcomer", "newcomer-password-1");
        assertEquals(400, api.status(api.post("/v1/register", null, good.replace("\"iterations\":1", "\"iterations\":3"))));
        assertEquals(400, api.status(api.post("/v1/register", null, good.replaceAll("\"salt\":\"[^\"]+\"", "\"salt\":\"AAEC\""))));
        assertEquals(400, api.status(api.post("/v1/register", null, good.replaceAll("\"authKey\":\"[^\"]+\"", "\"authKey\":\"short\""))));
        assertEquals(400, api.status(api.post("/v1/register", null, "{not json")));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM users WHERE username='newcomer'").getFirst());
    }

    @Test
    void theServerNeverSeesThePasswordOnlyAHashOfTheDerivedKey() {
        setMode(root, "OPEN");
        String body = api.registerJson("newcomer", "newcomer-password-1");
        api.post("/v1/register", null, body);
        String stored = TestDatabase.query("SELECT auth_hash FROM users WHERE username='newcomer'").getFirst();
        assertTrue(stored.startsWith("$argon2id$"));
        assertFalse(stored.contains(body.replaceAll(".*\"authKey\":\"([^\"]+)\".*", "$1")));
        assertFalse(body.contains("newcomer-password-1"));
    }

    private String id(String username) {
        return TestDatabase.query("SELECT id FROM users WHERE username='" + username + "'").getFirst();
    }
}
