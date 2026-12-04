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

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * User management, access control (including custom permissions), the password policy, switch user
 * and messages. These are the rules that decide who may do what to whom, so each one is a test.
 *
 * <p>Cast: {@code root} (SuperAdmin), {@code carol} (admin), {@code erin} (another admin), and
 * {@code bob}, {@code frank} (standard users).</p>
 */
@Testcontainers(disabledWithoutDocker = true)
class AdminIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    String root;
    String carol;
    String bob;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("carol", "admin");
        api.account("erin", "admin");
        api.account("bob", "user");
        api.account("frank", "user");
        root = api.token("root");
        carol = api.token("carol");
        bob = api.token("bob");
    }

    private String id(String username) {
        return TestDatabase.query("SELECT id FROM users WHERE username='" + username + "'").getFirst();
    }

    private String roleOf(String username) {
        return api.login(username).path("user").path("role").asString();
    }

    private List<String> actionsOf(String token) {
        List<String> actions = new ArrayList<>();
        api.body(api.post("/v1/auth/keepalive", token, null)).path("allowedActions").forEach(a -> actions.add(a.asString()));
        return actions;
    }

    private MvcResult update(String token, String username, String json) {
        return api.patch("/v1/admin/users/" + id(username), token, json);
    }

    // ------------------------------------------------------------------ user list

    @Test
    void theListNeedsTheManageUsersPermission() {
        assertEquals(200, api.status(api.get("/v1/admin/users", carol)));
        assertEquals(403, api.status(api.get("/v1/admin/users", bob)));
        assertEquals(401, api.status(api.get("/v1/admin/users", null)));
    }

    @Test
    void theSuperAdminIsHiddenFromEveryoneElse() {
        List<String> forCarol = new ArrayList<>();
        api.body(api.get("/v1/admin/users", carol)).path("users").forEach(u -> forCarol.add(u.path("username").asString()));
        assertFalse(forCarol.contains("root"));
        assertEquals(4, forCarol.size());
        assertEquals(5, api.body(api.get("/v1/admin/users", root)).path("users").size());
    }

    @Test
    void theListShowsRoleAndStatus() {
        JsonNode users = api.body(api.get("/v1/admin/users", root)).path("users");
        for (JsonNode u : users) {
            String name = u.path("username").asString();
            String expected = name.equals("root") ? "SUPERADMIN" : name.equals("carol") || name.equals("erin") ? "ADMIN" : "USER";
            assertEquals(expected, u.path("role").asString(), name);
            assertEquals("ACTIVE", u.path("status").asString());
        }
    }

    @Test
    void lastLoginIsOnlyShownToThoseWhoMaySeeIt() {
        TestDatabase.execute("INSERT INTO user_attributes (user_id, attr_key, attr_value, granted_at) VALUES ('" + id("bob") + "', 'can.users.manage', 'true', NOW())");
        // bob may manage users but was not given the right to see last logins.
        for (JsonNode u : api.body(api.get("/v1/admin/users", bob)).path("users")) {
            assertTrue(u.path("lastLoginAt").isNull(), u.path("username").asString());
        }
        assertTrue(api.body(api.get("/v1/admin/users", carol)).path("users").get(0).path("lastLoginAt").isNumber());
    }

    // ------------------------------------------------------------------ changing and deleting users

    @Test
    void anAdminCanDisableAndEnableAStandardUserAndDisablingEndsTheirSession() {
        assertEquals(200, api.status(update(carol, "bob", "{\"status\":\"DISABLED\"}")));
        assertEquals(401, api.status(api.post("/v1/auth/keepalive", bob, null)), "the session must die at once");
        assertEquals(401, api.status(api.loginResult("bob", Api.PASSWORD)));
        assertEquals(200, api.status(update(carol, "bob", "{\"status\":\"ACTIVE\"}")));
        assertEquals(200, api.status(api.loginResult("bob", Api.PASSWORD)));
    }

    @Test
    void anAdminCanPromoteAStandardUserButOnlyTheSuperAdminCanDemote() {
        assertEquals(200, api.status(update(carol, "bob", "{\"role\":\"ADMIN\"}")));
        assertEquals("ADMIN", roleOf("bob"));
        assertEquals(403, api.status(update(carol, "bob", "{\"role\":\"USER\"}")));
        assertEquals("ADMIN", roleOf("bob"));
        assertEquals(200, api.status(update(root, "bob", "{\"role\":\"USER\"}")));
        assertEquals("USER", roleOf("bob"));
    }

    @Test
    void aStandardUserCannotChangeAnything() {
        assertEquals(200, api.status(api.patch("/v1/admin/users/" + id("frank"), carol, "{\"status\":\"DISABLED\"}")));
        TestDatabase.execute("UPDATE users SET status='ACTIVE' WHERE username='frank'");
        assertEquals(403, api.status(update(bob, "frank", "{\"status\":\"DISABLED\"}")));
        assertEquals(403, api.status(update(bob, "frank", "{\"role\":\"ADMIN\"}")));
    }

    @Test
    void nobodyCanTouchTheSuperAdminOrThemselves() {
        assertEquals(403, api.status(update(carol, "root", "{\"status\":\"DISABLED\"}")));
        assertEquals(403, api.status(update(root, "root", "{\"status\":\"DISABLED\"}")));
        assertEquals(403, api.status(update(carol, "carol", "{\"role\":\"USER\"}")));
        assertEquals(403, api.status(api.delete("/v1/admin/users/" + id("root"), carol)));
        assertEquals(403, api.status(api.delete("/v1/admin/users/" + id("carol"), carol)));
        assertEquals(403, api.status(api.delete("/v1/admin/users/" + id("root"), root)));
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM system_owner").getFirst());
    }

    @Test
    void anAdminCannotChangeAnotherAdmin() {
        assertEquals(403, api.status(update(carol, "erin", "{\"status\":\"DISABLED\"}")));
        assertEquals(403, api.status(update(carol, "erin", "{\"role\":\"USER\"}")));
        assertEquals(403, api.status(api.delete("/v1/admin/users/" + id("erin"), carol)));
        assertEquals(200, api.status(update(root, "erin", "{\"status\":\"DISABLED\"}")));
    }

    @Test
    void theSuperAdminRoleCanNeverBeAssigned() {
        assertEquals(400, api.status(update(root, "bob", "{\"role\":\"SUPERADMIN\"}")));
        assertEquals(400, api.status(update(root, "bob", "{\"role\":\"GOD\"}")));
        assertEquals(400, api.status(update(root, "bob", "{}")));
        assertEquals(400, api.status(update(root, "bob", "{\"status\":\"BANNED\"}")));
    }

    @Test
    void deletingRemovesTheAccountAndEverythingAttachedToIt() {
        String frankToken = api.token("frank");
        assertEquals(200, api.status(api.delete("/v1/admin/users/" + id("frank"), carol)));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM users WHERE username='frank'").getFirst());
        assertEquals(401, api.status(api.post("/v1/auth/keepalive", frankToken, null)));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM user_templates ut LEFT JOIN users u ON u.id = ut.user_id WHERE u.id IS NULL").getFirst());
    }

    @Test
    void deletingNeedsTheDeletePermissionAndAnExistingUser() {
        assertEquals(403, api.status(api.delete("/v1/admin/users/" + id("frank"), bob)));
        assertEquals(400, api.status(api.delete("/v1/admin/users/00000000-0000-0000-0000-000000000000", carol)));
        assertEquals(400, api.status(api.delete("/v1/admin/users/not-a-uuid", carol)));
    }

    // ------------------------------------------------------------------ access control

    @Test
    void theTemplateListsTheSeventeenBuiltInPermissions() {
        JsonNode attrs = api.body(api.get("/v1/admin/access/templates/user", carol)).path("attributes");
        assertEquals(17, attrs.size());
        long granted = 0;
        for (JsonNode a : attrs) {
            assertFalse(a.path("custom").asBoolean());
            if (a.path("granted").asBoolean()) granted++;
        }
        assertEquals(7, granted);
        assertEquals(403, api.status(api.get("/v1/admin/access/templates/user", bob)));
        assertEquals(400, api.status(api.get("/v1/admin/access/templates/other", carol)));
    }

    @Test
    void changingTheUserTemplateReachesSignedInUsersAtTheNextKeepalive() {
        assertFalse(actionsOf(bob).contains("logs.view"));
        List<String> grants = new ArrayList<>();
        api.body(api.get("/v1/admin/access/templates/user", root)).path("attributes").forEach(a -> {
            if (a.path("granted").asBoolean()) grants.add("\"" + a.path("key").asString() + "\"");
        });
        grants.add("\"can.logs.view\"");
        assertEquals(200, api.status(api.put("/v1/admin/access/templates/user", root, "{\"granted\":[" + String.join(",", grants) + "]}")));
        assertTrue(actionsOf(bob).contains("logs.view"));
    }

    @Test
    void anUnknownPermissionKeyIsRefused() {
        assertEquals(400, api.status(api.put("/v1/admin/access/templates/user", root, "{\"granted\":[\"can.nope\"]}")));
        assertEquals(400, api.status(api.put("/v1/admin/access/templates/user", root, "{}")));
    }

    @Test
    void onlyTheSuperAdminMayEditTheAdminTemplateAndItMustKeepAccessManagement() {
        assertEquals(403, api.status(api.put("/v1/admin/access/templates/admin", carol, "{\"granted\":[\"can.access.manage\"]}")));
        assertEquals(400, api.status(api.put("/v1/admin/access/templates/admin", root, "{\"granted\":[\"can.users.create\"]}")),
                "access control must not be able to lock itself out");
        assertEquals(200, api.status(api.put("/v1/admin/access/templates/admin", root, "{\"granted\":[\"can.access.manage\",\"can.users.create\"]}")));
        assertFalse(actionsOf(api.token("erin")).contains("logs.view"));
    }

    /** The permissions the access screen currently shows as on for a user, as the keys the client would send back. */
    private List<String> effective(String token, String username) {
        List<String> keys = new ArrayList<>();
        api.body(api.get("/v1/admin/access/users/" + id(username), token)).path("attributes").forEach(a -> {
            if (a.path("granted").asBoolean()) keys.add(a.path("key").asString());
        });
        return keys;
    }

    private static String json(List<String> keys) {
        return "{\"granted\":[" + String.join(",", keys.stream().map(k -> "\"" + k + "\"").toList()) + "]}";
    }

    @Test
    void theUserAccessScreenShowsWhatTheUserEffectivelyHasAndWhereItComesFrom() {
        JsonNode attrs = api.body(api.get("/v1/admin/access/users/" + id("bob"), carol)).path("attributes");
        for (JsonNode a : attrs) {
            boolean fromTemplate = List.of("can.files.manage", "can.settings.use", "can.account.change_password", "can.account.change_username",
                    "can.password_manager.use", "can.styler.use", "can.vault_location.manage").contains(a.path("key").asString());
            assertEquals(fromTemplate, a.path("fromTemplate").asBoolean(), a.path("key").asString());
            assertEquals(fromTemplate, a.path("granted").asBoolean(), "effective permissions are shown as on");
        }
    }

    @Test
    void aPersonalGrantAddsToWhatTheTemplateGives() {
        List<String> keys = new ArrayList<>(effective(carol, "bob"));
        keys.add("can.users.create");
        assertEquals(200, api.status(api.put("/v1/admin/access/users/" + id("bob"), carol, json(keys))));
        assertTrue(actionsOf(bob).contains("users.create"));
        assertTrue(actionsOf(bob).contains("files.manage"), "what the template gives is kept");
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM user_attributes WHERE attr_key='can.users.create' AND attr_value='true'").getFirst());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM user_attributes WHERE attr_key='can.files.manage'").getFirst(),
                "what the template already gives is not stored again");
    }

    @Test
    void aPermissionCanBeTakenAwayFromOneUserWithoutChangingTheTemplate() {
        String frank = api.token("frank");
        List<String> keys = new ArrayList<>(effective(carol, "bob"));
        assertTrue(keys.remove("can.files.manage"));
        assertEquals(200, api.status(api.put("/v1/admin/access/users/" + id("bob"), carol, json(keys))));

        assertFalse(actionsOf(bob).contains("files.manage"), "revoked for bob");
        assertTrue(actionsOf(bob).contains("settings.use"), "the rest is untouched");
        assertTrue(actionsOf(frank).contains("files.manage"), "another user of the same template keeps it");
        assertEquals("false", TestDatabase.query("SELECT attr_value FROM user_attributes WHERE attr_key='can.files.manage'").getFirst());
        JsonNode shown = api.body(api.get("/v1/admin/access/users/" + id("bob"), carol)).path("attributes");
        for (JsonNode a : shown) {
            if (a.path("key").asString().equals("can.files.manage")) {
                assertTrue(a.path("fromTemplate").asBoolean(), "the template still grants it");
                assertFalse(a.path("granted").asBoolean(), "but the user no longer has it");
            }
        }

        keys.add("can.files.manage");
        assertEquals(200, api.status(api.put("/v1/admin/access/users/" + id("bob"), carol, json(keys))));
        assertTrue(actionsOf(bob).contains("files.manage"), "giving it back works");
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM user_attributes WHERE attr_key='can.files.manage'").getFirst(),
                "giving it back removes the override instead of storing a redundant grant");
    }

    @Test
    void theSuperAdminCanChangeWhatAnAdminMayDoAndTheBoxesAreNotLocked() {
        List<String> keys = new ArrayList<>(effective(root, "carol"));
        assertEquals(17, keys.size(), "an admin effectively has everything the admin template gives");
        assertTrue(keys.remove("can.logs.view"));
        assertEquals(200, api.status(api.put("/v1/admin/access/users/" + id("carol"), root, json(keys))));

        assertFalse(actionsOf(carol).contains("logs.view"));
        assertTrue(actionsOf(carol).contains("users.manage"));
        assertTrue(actionsOf(api.token("erin")).contains("logs.view"), "the other admin is unaffected");
        assertEquals(17, api.body(api.get("/v1/admin/access/templates/admin", root)).path("attributes").findValues("granted").stream().filter(JsonNode::asBoolean).count(),
                "the admin template itself is unchanged");
    }

    @Test
    void takingAwayEverythingFromAUserLeavesThemSignedInButAble() {
        assertEquals(200, api.status(api.put("/v1/admin/access/users/" + id("bob"), carol, "{\"granted\":[]}")));
        assertEquals(List.of(), actionsOf(bob));
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", bob, null)), "the session itself is not affected");
    }

    @Test
    void aRevocationOnlyAppliesToBooleanPermissionsAndNeverToTheTemplate() {
        // A stray "false" row for a key that is not a boolean permission must not remove anything.
        TestDatabase.execute("INSERT INTO attribute_definitions (attr_key, applies_to, value_type, multi_valued, description) VALUES ('dept', 'SUBJECT', 'STRING', 0, 'x')",
                "INSERT INTO user_attributes (user_id, attr_key, attr_value, granted_at) VALUES ('" + id("bob") + "', 'dept', 'false', NOW())");
        assertTrue(actionsOf(bob).contains("files.manage"));
        TestDatabase.execute("DELETE FROM user_attributes WHERE attr_key='dept'", "DELETE FROM attribute_definitions WHERE attr_key='dept'");
    }

    @Test
    void accessRulesProtectTheSuperAdminAdminsAndTheCallerThemself() {
        assertEquals(403, api.status(api.get("/v1/admin/access/users/" + id("root"), carol)));
        assertEquals(403, api.status(api.get("/v1/admin/access/users/" + id("carol"), carol)));
        assertEquals(403, api.status(api.get("/v1/admin/access/users/" + id("erin"), carol)));
        assertEquals(200, api.status(api.get("/v1/admin/access/users/" + id("erin"), root)));
        assertEquals(403, api.status(api.get("/v1/admin/access/users/" + id("bob"), bob)));
    }

    // ------------------------------------------------------------------ custom permission sets

    private MvcResult createSet(String token, String name, String... keys) {
        String granted = String.join(",", java.util.Arrays.stream(keys).map(k -> "\"" + k + "\"").toList());
        return api.post("/v1/admin/access/templates", token, "{\"name\":\"" + name + "\",\"granted\":[" + granted + "]}");
    }

    private MvcResult assign(String token, String username, String... sets) {
        String names = String.join(",", java.util.Arrays.stream(sets).map(k -> "\"" + k + "\"").toList());
        return api.put("/v1/admin/access/users/" + id(username) + "/templates", token, "{\"templates\":[" + names + "]}");
    }

    @Test
    void theSuperAdminCreatesANamedPermissionSetAndGivesItToAUser() {
        assertEquals(200, api.status(createSet(root, "Auditors", "can.logs.view", "can.users.view_last_login")));
        assertFalse(actionsOf(bob).contains("logs.view"), "creating a set gives it to nobody");

        assertEquals(200, api.status(assign(carol, "bob", "Auditors")));
        assertTrue(actionsOf(bob).contains("logs.view"));
        assertTrue(actionsOf(bob).contains("users.view_last_login"));
        assertTrue(actionsOf(bob).contains("files.manage"), "the user keeps the normal permissions");
        assertFalse(actionsOf(api.token("frank")).contains("logs.view"), "other users do not get it");
        assertEquals("USER", roleOf("bob"), "a permission set never changes the role");
    }

    @Test
    void theUserAccessScreenListsTheSetsAndWhoHasThem() {
        createSet(root, "Auditors", "can.logs.view");
        createSet(root, "Helpers", "can.users.set_status");
        assign(root, "bob", "Auditors");
        JsonNode templates = api.body(api.get("/v1/admin/access/users/" + id("bob"), carol)).path("templates");
        assertEquals(2, templates.size());
        for (JsonNode t : templates) {
            assertEquals(t.path("name").asString().equals("Auditors"), t.path("assigned").asBoolean(), t.path("name").asString());
        }
        boolean shownAsFromTemplate = false;
        for (JsonNode a : api.body(api.get("/v1/admin/access/users/" + id("bob"), carol)).path("attributes")) {
            if (a.path("key").asString().equals("can.logs.view")) {
                shownAsFromTemplate = a.path("fromTemplate").asBoolean() && a.path("granted").asBoolean();
            }
        }
        assertTrue(shownAsFromTemplate);
    }

    @Test
    void aSetCanBeEditedAndTheChangeReachesEveryoneWhoHasIt() {
        createSet(root, "Auditors", "can.logs.view");
        assign(root, "bob", "Auditors");
        assign(root, "frank", "Auditors");
        assertEquals(200, api.status(api.put("/v1/admin/access/templates/Auditors", root, "{\"granted\":[\"can.users.manage\"]}")));
        assertFalse(actionsOf(bob).contains("logs.view"));
        assertTrue(actionsOf(bob).contains("users.manage"));
        assertTrue(actionsOf(api.token("frank")).contains("users.manage"));
        assertEquals(1, api.body(api.get("/v1/admin/access/templates/Auditors", root)).path("attributes").findValues("granted").stream().filter(JsonNode::asBoolean).count());
    }

    @Test
    void deletingASetTakesItAwayFromEveryone() {
        createSet(root, "Auditors", "can.logs.view");
        assign(root, "bob", "Auditors");
        assertTrue(actionsOf(bob).contains("logs.view"));
        assertEquals(200, api.status(api.delete("/v1/admin/access/templates/Auditors", root)));
        assertFalse(actionsOf(bob).contains("logs.view"));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM attribute_templates WHERE name='Auditors'").getFirst());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM user_templates WHERE template_id NOT IN (SELECT id FROM attribute_templates)").getFirst());
        assertEquals("USER", roleOf("bob"));
    }

    @Test
    void theBuiltInSetsCannotBeDeletedOrRecreated() {
        assertEquals(400, api.status(api.delete("/v1/admin/access/templates/user", root)));
        assertEquals(400, api.status(api.delete("/v1/admin/access/templates/admin", root)));
        assertEquals(400, api.status(api.delete("/v1/admin/access/templates/Nothing", root)));
        for (String reserved : new String[]{"user", "admin", "Admin", "USER", "superadmin", "Standard", "root"}) {
            assertEquals(409, api.status(createSet(root, reserved, "can.logs.view")), reserved);
        }
        assertEquals("2", TestDatabase.query("SELECT COUNT(*) FROM attribute_templates").getFirst());
    }

    @Test
    void setNamesAreValidatedAndUniqueIgnoringCase() {
        for (String bad : new String[]{"", " ", "1abc", "a;b", "a/b", "x".repeat(49), "a<b>", "n\\u0000ame"}) {
            assertEquals(400, api.status(createSet(root, bad, "can.logs.view")), bad);
        }
        assertEquals(200, api.status(createSet(root, "Night Shift_2-b", "can.logs.view")));
        assertEquals(409, api.status(createSet(root, "night shift_2-b", "can.logs.view")));
        assertEquals(400, api.status(createSet(root, "Other", "can.nope")), "an unknown permission key is refused");
    }

    @Test
    void anAdminCanGiveASetToAStandardUserButCannotCreateEditOrDeleteOne() {
        createSet(root, "Auditors", "can.logs.view");
        assertEquals(403, api.status(createSet(carol, "Mine", "can.logs.view")));
        assertEquals(403, api.status(api.put("/v1/admin/access/templates/Auditors", carol, "{\"granted\":[\"can.users.manage\"]}")));
        assertEquals(403, api.status(api.delete("/v1/admin/access/templates/Auditors", carol)));
        assertEquals(200, api.status(assign(carol, "bob", "Auditors")));
        assertEquals(403, api.status(createSet(bob, "Mine", "can.logs.view")));
        assertEquals(403, api.status(assign(bob, "frank", "Auditors")));
    }

    @Test
    void assigningASetFollowsTheSameProtectionsAsEditingAccess() {
        createSet(root, "Auditors", "can.logs.view");
        assertEquals(403, api.status(assign(carol, "carol", "Auditors")), "not to yourself");
        assertEquals(403, api.status(assign(carol, "erin", "Auditors")), "an admin cannot change another admin");
        assertEquals(403, api.status(assign(carol, "root", "Auditors")), "nobody changes the SuperAdmin");
        assertEquals(200, api.status(assign(root, "erin", "Auditors")), "the SuperAdmin can");
        assertEquals(400, api.status(assign(root, "bob", "NoSuchSet")));
        assertEquals(400, api.status(assign(root, "bob", "user")), "the built-in sets are not assignable here");
        assertEquals("ADMIN", roleOf("erin"));
    }

    @Test
    void theSetListShowsTheBuiltInSetsFirstThenTheCustomOnes() {
        createSet(root, "Zeta", "can.logs.view");
        createSet(root, "Alpha", "can.logs.view");
        List<String> names = new ArrayList<>();
        api.body(api.get("/v1/admin/access/templates", carol)).path("templates").forEach(t -> names.add(t.path("name").asString()));
        assertEquals(List.of("user", "admin", "Alpha", "Zeta"), names);
        assertEquals(403, api.status(api.get("/v1/admin/access/templates", bob)));
    }

    @Test
    void aSetCanContainACustomPermissionAndSurvivesItsDeletion() {
        api.post("/v1/admin/access/permissions", root, "{\"action\":\"reports.view\",\"description\":\"View reports\"}");
        createSet(root, "Reporters", "can.reports.view");
        assign(root, "bob", "Reporters");
        assertTrue(actionsOf(bob).contains("reports.view"));
        api.delete("/v1/admin/access/permissions/reports.view", root);
        assertFalse(actionsOf(bob).contains("reports.view"));
        assertEquals(200, api.status(api.get("/v1/admin/access/templates/Reporters", root)), "the set itself remains");
    }

    // ------------------------------------------------------------------ custom permissions

    @Test
    void theSuperAdminCreatesACustomPermissionThatCanBeGrantedAndAppearsInAllowedActions() {
        MvcResult created = api.post("/v1/admin/access/permissions", root, "{\"action\":\"reports.view\",\"description\":\"View reports\"}");
        assertEquals(200, api.status(created));
        assertEquals("can.reports.view", api.body(created).path("key").asString());

        boolean listed = false;
        for (JsonNode a : api.body(api.get("/v1/admin/access/templates/user", root)).path("attributes")) {
            if (a.path("key").asString().equals("can.reports.view")) {
                listed = true;
                assertTrue(a.path("custom").asBoolean());
                assertEquals("View reports", a.path("description").asString());
            }
        }
        assertTrue(listed, "the new permission must show up in the access screens");
        assertFalse(actionsOf(bob).contains("reports.view"), "creating it grants it to nobody");

        assertEquals(200, api.status(api.put("/v1/admin/access/users/" + id("bob"), carol, "{\"granted\":[\"can.reports.view\"]}")));
        assertTrue(actionsOf(bob).contains("reports.view"));
        assertFalse(actionsOf(api.token("frank")).contains("reports.view"), "only the user it was granted to has it");
    }

    @Test
    void aCustomPermissionCanBeGrantedThroughATemplate() {
        api.post("/v1/admin/access/permissions", root, "{\"action\":\"reports.view\",\"description\":\"View reports\"}");
        List<String> grants = new ArrayList<>(List.of("\"can.reports.view\""));
        assertEquals(200, api.status(api.put("/v1/admin/access/templates/user", root, "{\"granted\":[" + String.join(",", grants) + "]}")));
        assertTrue(actionsOf(bob).contains("reports.view"));
        assertTrue(actionsOf(api.token("frank")).contains("reports.view"));
    }

    @Test
    void creatingACustomPermissionIsForTheSuperAdminOnly() {
        String body = "{\"action\":\"reports.view\",\"description\":\"View reports\"}";
        assertEquals(403, api.status(api.post("/v1/admin/access/permissions", carol, body)), "an admin is not enough");
        assertEquals(403, api.status(api.post("/v1/admin/access/permissions", bob, body)));
        assertEquals(401, api.status(api.post("/v1/admin/access/permissions", null, body)));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM attribute_definitions WHERE is_custom = 1").getFirst());
    }

    @Test
    void customPermissionNamesAreValidated() {
        for (String bad : new String[]{"Reports.View", "reports view", "reports..view", ".reports", "reports.", "1reports", "reports-view",
                "", "a".repeat(61), "a.b.c.d.e", "reports.view;drop", "reports\\u0000x"}) {
            assertEquals(400, api.status(api.post("/v1/admin/access/permissions", root, "{\"action\":\"" + bad + "\",\"description\":\"x\"}")), bad);
        }
        assertEquals(400, api.status(api.post("/v1/admin/access/permissions", root, "{\"action\":\"reports.view\",\"description\":\"\"}")));
        assertEquals(400, api.status(api.post("/v1/admin/access/permissions", root, "{\"action\":\"reports.view\"}")));
        assertEquals(400, api.status(api.post("/v1/admin/access/permissions", root, "{\"action\":\"reports.view\",\"description\":\"" + "x".repeat(256) + "\"}")));
        assertEquals(200, api.status(api.post("/v1/admin/access/permissions", root, "{\"action\":\"a_b.c1\",\"description\":\"ok\"}")));
        assertEquals(200, api.status(api.post("/v1/admin/access/permissions", root, "{\"action\":\"" + "a".repeat(24) + "." + "b".repeat(24) + "\",\"description\":\"long but legal\"}")));
    }

    @Test
    void aCustomPermissionCannotShareAnExistingName() {
        String body = "{\"action\":\"reports.view\",\"description\":\"View reports\"}";
        assertEquals(200, api.status(api.post("/v1/admin/access/permissions", root, body)));
        assertEquals(409, api.status(api.post("/v1/admin/access/permissions", root, body)));
        assertEquals(409, api.status(api.post("/v1/admin/access/permissions", root, "{\"action\":\"files.manage\",\"description\":\"clash\"}")),
                "a built-in action name is taken");
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM policies WHERE action='reports.view'").getFirst());
    }

    @Test
    void deletingACustomPermissionRemovesEveryGrantAndItsPolicy() {
        api.post("/v1/admin/access/permissions", root, "{\"action\":\"reports.view\",\"description\":\"View reports\"}");
        api.put("/v1/admin/access/users/" + id("bob"), root, "{\"granted\":[\"can.reports.view\"]}");
        api.put("/v1/admin/access/templates/user", root, "{\"granted\":[\"can.reports.view\"]}");
        assertTrue(actionsOf(bob).contains("reports.view"));

        assertEquals(200, api.status(api.delete("/v1/admin/access/permissions/reports.view", root)));

        assertFalse(actionsOf(bob).contains("reports.view"));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM attribute_definitions WHERE attr_key='can.reports.view'").getFirst());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM user_attributes WHERE attr_key='can.reports.view'").getFirst());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM template_attributes WHERE attr_key='can.reports.view'").getFirst());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM policies WHERE action='reports.view'").getFirst());
        assertEquals(200, api.status(api.post("/v1/admin/access/permissions", root, "{\"action\":\"reports.view\",\"description\":\"again\"}")),
                "the name can be used again");
    }

    @Test
    void theBuiltInPermissionsCanNeverBeDeleted() {
        for (String builtIn : new String[]{"files.manage", "users.create", "access.manage", "logs.view"}) {
            assertEquals(400, api.status(api.delete("/v1/admin/access/permissions/" + builtIn, root)), builtIn);
        }
        assertEquals(17, api.body(api.get("/v1/admin/access/templates/admin", root)).path("attributes").size());
        assertEquals(17, actionsOf(root).size());
        assertEquals(400, api.status(api.delete("/v1/admin/access/permissions/never.existed", root)));
    }

    @Test
    void deletingACustomPermissionIsForTheSuperAdminOnly() {
        api.post("/v1/admin/access/permissions", root, "{\"action\":\"reports.view\",\"description\":\"View reports\"}");
        assertEquals(403, api.status(api.delete("/v1/admin/access/permissions/reports.view", carol)));
        assertEquals(403, api.status(api.delete("/v1/admin/access/permissions/reports.view", bob)));
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM attribute_definitions WHERE attr_key='can.reports.view'").getFirst());
    }

    // ------------------------------------------------------------------ password policy

    @Test
    void everyoneReadsThePolicyButOnlyTheSuperAdminChangesIt() {
        JsonNode policy = api.body(api.get("/v1/system/policy", bob)).path("policy");
        assertEquals(12, policy.path("minLength").asInt());
        assertEquals(90, policy.path("expirationDays").asInt());
        String change = "{\"minLength\":14,\"maxLength\":100,\"requireUppercase\":true,\"requireNumber\":true,\"requireSpecial\":false,\"minEntropyBits\":40,\"expirationDays\":30}";
        assertEquals(403, api.status(api.put("/v1/system/policy", bob, change)));
        assertEquals(403, api.status(api.put("/v1/system/policy", carol, change)), "an admin is not enough");
        assertEquals(200, api.status(api.put("/v1/system/policy", root, change)));
        JsonNode saved = api.body(api.get("/v1/system/policy", bob)).path("policy");
        assertEquals(14, saved.path("minLength").asInt());
        assertTrue(saved.path("requireUppercase").asBoolean());
        assertEquals(30, saved.path("expirationDays").asInt());
    }

    @Test
    void thePolicyCannotGoBelowTheFloors() {
        for (String bad : new String[]{
                "{\"minLength\":8,\"maxLength\":100,\"requireUppercase\":false,\"requireNumber\":false,\"requireSpecial\":false,\"minEntropyBits\":0,\"expirationDays\":90}",
                "{\"minLength\":12,\"maxLength\":500,\"requireUppercase\":false,\"requireNumber\":false,\"requireSpecial\":false,\"minEntropyBits\":0,\"expirationDays\":90}",
                "{\"minLength\":30,\"maxLength\":20,\"requireUppercase\":false,\"requireNumber\":false,\"requireSpecial\":false,\"minEntropyBits\":0,\"expirationDays\":90}",
                "{\"minLength\":12,\"maxLength\":100,\"requireUppercase\":false,\"requireNumber\":false,\"requireSpecial\":false,\"minEntropyBits\":999,\"expirationDays\":90}",
                "{\"minLength\":12,\"maxLength\":100,\"requireUppercase\":false,\"requireNumber\":false,\"requireSpecial\":false,\"minEntropyBits\":0,\"expirationDays\":-5}"}) {
            assertEquals(400, api.status(api.put("/v1/system/policy", root, bad)), bad);
        }
    }

    @Test
    void passwordExpiryFollowsThePolicy() {
        api.put("/v1/system/policy", root, "{\"minLength\":12,\"maxLength\":128,\"requireUppercase\":false,\"requireNumber\":false,\"requireSpecial\":false,\"minEntropyBits\":0,\"expirationDays\":10}");
        TestDatabase.execute("UPDATE users SET password_changed_at = DATE_SUB(NOW(), INTERVAL 11 DAY) WHERE username='bob'");
        assertTrue(api.login("bob").path("user").path("mustChangePassword").asBoolean());
        api.put("/v1/system/policy", root, "{\"minLength\":12,\"maxLength\":128,\"requireUppercase\":false,\"requireNumber\":false,\"requireSpecial\":false,\"minEntropyBits\":0,\"expirationDays\":0}");
        assertFalse(api.login("bob").path("user").path("mustChangePassword").asBoolean(), "0 days means never expire");
    }

    // ------------------------------------------------------------------ switch user

    private String switchBody(String targetUsername, String actorPassword) {
        return "{\"targetUserId\":\"" + id(targetUsername) + "\",\"currentAuthKey\":\"" + api.authKey("root", actorPassword) + "\"}";
    }

    @Test
    void theSuperAdminCanActAsAStandardUser() {
        MvcResult r = api.post("/v1/admin/switch-user", root, switchBody("bob", Api.PASSWORD));
        assertEquals(200, api.status(r));
        JsonNode body = api.body(r);
        assertEquals("bob", body.path("user").path("username").asString());
        assertEquals("USER", body.path("user").path("role").asString());
        String switched = body.path("token").asString();
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", switched, null)));
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", root, null)), "the SuperAdmin's own session stays valid");
        assertEquals("root", TestDatabase.query("SELECT i.username FROM sessions s JOIN users i ON i.id = s.impersonator_id WHERE s.user_id='" + id("bob") + "'").getFirst());
    }

    @Test
    void onlyTheSuperAdminMaySwitchUser() {
        assertEquals(403, api.status(api.post("/v1/admin/switch-user", carol, "{\"targetUserId\":\"" + id("bob") + "\",\"currentAuthKey\":\"" + api.authKey("carol", Api.PASSWORD) + "\"}")));
        assertEquals(403, api.status(api.post("/v1/admin/switch-user", bob, "{\"targetUserId\":\"" + id("frank") + "\",\"currentAuthKey\":\"" + api.authKey("bob", Api.PASSWORD) + "\"}")));
    }

    @Test
    void switchingNeedsTheSuperAdminsPasswordAndWrongTriesCount() {
        MvcResult r = api.post("/v1/admin/switch-user", root, switchBody("bob", "not my password"));
        assertEquals(401, api.status(r));
        assertEquals("{\"ok\":false,\"error\":\"invalid_credentials\"}", api.text(r));
        assertEquals("1", TestDatabase.query("SELECT failed_attempts FROM users WHERE username='root'").getFirst());
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM sessions WHERE impersonator_id IS NOT NULL").getFirst());
    }

    @Test
    void switchingToYourselfADisabledAccountOrAnUnknownOneIsRefused() {
        assertEquals(400, api.status(api.post("/v1/admin/switch-user", root, switchBody("root", Api.PASSWORD))));
        TestDatabase.execute("UPDATE users SET status='DISABLED' WHERE username='frank'");
        assertEquals(400, api.status(api.post("/v1/admin/switch-user", root, switchBody("frank", Api.PASSWORD))));
        assertEquals(400, api.status(api.post("/v1/admin/switch-user", root,
                "{\"targetUserId\":\"00000000-0000-0000-0000-000000000000\",\"currentAuthKey\":\"" + api.authKey("root", Api.PASSWORD) + "\"}")));
    }

    @Test
    void aSwitchedSessionCannotChangeCredentialsRenameSwitchAgainOrReadMessages() {
        String switched = api.body(api.post("/v1/admin/switch-user", root, switchBody("bob", Api.PASSWORD))).path("token").asString();
        assertEquals(403, api.status(api.post("/v1/auth/change-username", switched, "{\"newUsername\":\"hijacked\"}")));
        assertEquals(403, api.status(api.post("/v1/auth/change-password", switched,
                "{\"currentAuthKey\":\"" + "A".repeat(43) + "\",\"salt\":\"" + "A".repeat(22) + "\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1,\"newAuthKey\":\"" + "A".repeat(43) + "\"}")));
        assertEquals(403, api.status(api.post("/v1/admin/switch-user", switched, switchBody("frank", Api.PASSWORD))));
        assertEquals(403, api.status(api.post("/v1/account/deletion-request", switched, null)));
        assertEquals("[]", api.body(api.post("/v1/account/messages/take", switched, null)).path("messages").toString());
        assertEquals("bob", TestDatabase.query("SELECT username FROM users WHERE id='" + id("bob") + "'").getFirst());
    }

    @Test
    void theSwitchedSessionHasTheTargetsPermissionsNotTheSuperAdminsAndEndsWithLogout() {
        String switched = api.body(api.post("/v1/admin/switch-user", root, switchBody("bob", Api.PASSWORD))).path("token").asString();
        assertEquals(403, api.status(api.get("/v1/admin/users", switched)), "acting as a standard user means a standard user's rights");
        assertEquals(200, api.status(api.post("/v1/auth/logout", switched, null)));
        assertEquals(401, api.status(api.post("/v1/auth/keepalive", switched, null)));
        assertEquals(200, api.status(api.get("/v1/admin/users", root)));
    }

    // ------------------------------------------------------------------ deletion requests and messages

    @Test
    void aDeletionRequestReachesEveryAdminAndTheSuperAdminOnce() {
        assertEquals(200, api.status(api.post("/v1/account/deletion-request", bob, null)));
        for (String admin : new String[]{"root", "carol", "erin"}) {
            JsonNode messages = api.body(api.post("/v1/account/messages/take", api.token(admin), null)).path("messages");
            assertEquals(1, messages.size(), admin);
            assertEquals("bob has requested their account be deleted.", messages.get(0).path("body").asString());
            assertEquals(0, api.body(api.post("/v1/account/messages/take", api.token(admin), null)).path("messages").size(), "read once");
        }
        assertEquals(0, api.body(api.post("/v1/account/messages/take", api.token("frank"), null)).path("messages").size());
    }

    @Test
    void aDeletionRequestCanGoToOneAdmin() {
        assertEquals(200, api.status(api.post("/v1/account/deletion-request", bob, "{\"adminId\":\"" + id("carol") + "\"}")));
        assertEquals(1, api.body(api.post("/v1/account/messages/take", carol, null)).path("messages").size());
        assertEquals(0, api.body(api.post("/v1/account/messages/take", root, null)).path("messages").size());
        assertEquals(0, api.body(api.post("/v1/account/messages/take", api.token("erin"), null)).path("messages").size());
    }

    @Test
    void aRequestToSomeoneWhoIsNotAnAdminSendsNothing() {
        assertEquals(400, api.status(api.post("/v1/account/deletion-request", bob, "{\"adminId\":\"" + id("frank") + "\"}")));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM messages").getFirst());
    }

    @Test
    void theAdminListHasAdminsOnlyAndNeedsASession() {
        JsonNode admins = api.body(api.get("/v1/account/admins", bob)).path("admins");
        List<String> names = new ArrayList<>();
        admins.forEach(a -> names.add(a.path("username").asString()));
        assertEquals(List.of("carol", "erin", "root"), names);
        assertEquals(401, api.status(api.get("/v1/account/admins", null)));
        assertNotNull(admins.get(0).path("id"));
    }

    @Test
    void messagesNeedASession() {
        assertEquals(401, api.status(api.post("/v1/account/messages/take", null, null)));
    }
}
