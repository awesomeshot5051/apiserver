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

import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Vault key slots: reading, replacing, and the password change that carries a slot. The server cannot tell
 * a real slot from random bytes, so these tests use random bytes and check the rules around them.
 */
@Testcontainers(disabledWithoutDocker = true)
class VaultIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    String rootToken;
    String bobToken;
    String carolToken;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("bob", "user");
        api.account("carol", "user");
        rootToken = api.token("root");
        bobToken = api.token("bob");
        carolToken = api.token("carol");
    }

    // ------------------------------------------------------------------ helpers

    private static String randomWrapped(int bytes) {
        byte[] b = new byte[bytes];
        new SecureRandom().nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static String slot(String id, String type, int keyVersion, String wrapped) {
        return "{\"slotId\":\"" + id + "\",\"type\":\"" + type + "\",\"slotVersion\":1,\"kdfFlags\":0,\"vaultKeyVersion\":" + keyVersion
                + ",\"wrapped\":\"" + wrapped + "\"}";
    }

    private static String slot(String type, int keyVersion) {
        return slot(UUID.randomUUID().toString(), type, keyVersion, randomWrapped(60));
    }

    private String put(String username, String token, long expectedRevision, String... slots) {
        return "{\"currentAuthKey\":\"" + api.authKey(username, Api.PASSWORD) + "\",\"expectedRevision\":" + expectedRevision
                + ",\"slots\":[" + String.join(",", slots) + "]}";
    }

    private MvcResult createVault(String username, String token) {
        return api.put("/v1/vault/slots", token, put(username, token, 0, slot("PASSWORD", 1)));
    }

    private String id(String username) {
        return TestDatabase.query("SELECT id FROM users WHERE username='" + username + "'").getFirst();
    }

    private String error(MvcResult r) {
        return api.body(r).path("error").asString();
    }

    // ------------------------------------------------------------------ reading

    @Test
    void anAccountWithoutAVaultHasRevisionZeroAndNoSlots() {
        MvcResult r = api.get("/v1/vault/slots", bobToken);
        assertEquals(200, api.status(r));
        JsonNode body = api.body(r);
        assertTrue(body.path("ok").asBoolean());
        assertEquals(0, body.path("revision").asInt());
        assertEquals(0, body.path("slots").size());
    }

    @Test
    void serverSideSyncIsReportedAsUnavailable() {
        assertEquals(false, api.body(api.get("/v1/vault/slots", bobToken)).path("sync").path("available").asBoolean());
    }

    @Test
    void readingNeedsASession() {
        assertEquals(401, api.status(api.get("/v1/vault/slots", null)));
        assertEquals(401, api.status(api.get("/v1/vault/slots", "x".repeat(43))));
    }

    // ------------------------------------------------------------------ creating and replacing

    @Test
    void theFirstVaultIsCreatedWithRevisionZeroAndReadBackExactly() {
        String wrapped = randomWrapped(60);
        String id = UUID.randomUUID().toString();
        MvcResult r = api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 0, slot(id, "PASSWORD", 1, wrapped)));
        assertEquals(200, api.status(r));
        assertEquals(1, api.body(r).path("revision").asInt());

        JsonNode read = api.body(api.get("/v1/vault/slots", bobToken));
        assertEquals(1, read.path("revision").asInt());
        assertEquals(1, read.path("slots").size());
        JsonNode s = read.path("slots").get(0);
        assertEquals(id, s.path("slotId").asString());
        assertEquals("PASSWORD", s.path("type").asString());
        assertEquals(1, s.path("slotVersion").asInt());
        assertEquals(0, s.path("kdfFlags").asInt());
        assertEquals(1, s.path("vaultKeyVersion").asInt());
        assertEquals(wrapped, s.path("wrapped").asString());
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM vault_slots WHERE user_id='" + id("bob") + "'").getFirst());
    }

    @Test
    void replacingNeedsThePasswordAndAWrongOneStoresNothingAndCountsAsAFailedLogin() {
        String body = "{\"currentAuthKey\":\"" + api.authKey("bob", "not the password") + "\",\"expectedRevision\":0,\"slots\":["
                + slot("PASSWORD", 1) + "]}";
        MvcResult r = api.put("/v1/vault/slots", bobToken, body);
        assertEquals(401, api.status(r));
        assertEquals("invalid_credentials", error(r));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM vault_slots").getFirst());
        assertEquals("1", TestDatabase.query("SELECT failed_attempts FROM users WHERE username='bob'").getFirst());
    }

    @Test
    void aStolenSessionCannotReplaceSlotsWithoutThePassword() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        String noKey = "{\"expectedRevision\":1,\"slots\":[" + slot("PASSWORD", 1) + "]}";
        assertEquals(400, api.status(api.put("/v1/vault/slots", bobToken, noKey)));
        assertEquals("1", api.body(api.get("/v1/vault/slots", bobToken)).path("revision").asString());
    }

    @Test
    void aStaleRevisionIsAConflictAndChangesNothing() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        MvcResult again = createVault("bob", bobToken); // a second computer that thinks there is no vault
        assertEquals(409, api.status(again));
        assertEquals("vault_conflict", error(again));
        assertEquals(1, api.body(api.get("/v1/vault/slots", bobToken)).path("revision").asInt());
        MvcResult ahead = api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 5, slot("PASSWORD", 1)));
        assertEquals(409, api.status(ahead));
    }

    @Test
    void replacingWithTheRightRevisionBumpsItAndReplacesEverySlot() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        MvcResult r = api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 1, slot("PASSWORD", 1), slot("RECOVERY", 1)));
        assertEquals(200, api.status(r));
        assertEquals(2, api.body(r).path("revision").asInt());
        assertEquals(2, api.body(r).path("slots").size());
        assertEquals("2", TestDatabase.query("SELECT COUNT(*) FROM vault_slots WHERE user_id='" + id("bob") + "' AND revision=2").getFirst());
        MvcResult back = api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 2, slot("PASSWORD", 1)));
        assertEquals(1, api.body(back).path("slots").size(), "the old recovery slot is gone because the new set replaced it");
    }

    @Test
    void theRulesForASetAreEnforcedThroughTheApi() {
        // Each of these is one rule from VaultSlotRulesTest, shown to reach the API and leave nothing behind.
        assertEquals(400, api.status(api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 0))));
        assertEquals(400, api.status(api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 0, slot("RECOVERY", 1)))));
        assertEquals(400, api.status(api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 0, slot("PASSWORD", 1), slot("PASSWORD", 1)))));
        assertEquals(400, api.status(api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 0, slot("PASSWORD", 1), slot("RECOVERY", 2)))));
        assertEquals(400, api.status(api.put("/v1/vault/slots", bobToken,
                put("bob", bobToken, 0, slot(UUID.randomUUID().toString(), "PASSWORD", 1, randomWrapped(8))))));
        assertEquals(400, api.status(api.put("/v1/vault/slots", bobToken, "{\"currentAuthKey\":\"" + api.authKey("bob", Api.PASSWORD) + "\"}")));
        assertEquals(400, api.status(api.put("/v1/vault/slots", bobToken, put("bob", bobToken, -1, slot("PASSWORD", 1)))));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM vault_slots").getFirst());
    }

    @Test
    void aNewVaultMustStartAtKeyVersionOne() {
        assertEquals(400, api.status(api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 0, slot("PASSWORD", 2)))));
    }

    @Test
    void theKeyVersionStaysOrGoesUpByExactlyOne() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        assertEquals(200, api.status(api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 1, slot("PASSWORD", 1)))));
        assertEquals(400, api.status(api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 2, slot("PASSWORD", 3)))), "skipping a version");
        assertEquals(200, api.status(api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 2, slot("PASSWORD", 2)))), "a rotation");
        assertEquals(400, api.status(api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 3, slot("PASSWORD", 1)))), "going back");
    }

    // ------------------------------------------------------------------ who may

    @Test
    void accountsNeverSeeEachOthersSlots() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        assertEquals(0, api.body(api.get("/v1/vault/slots", carolToken)).path("slots").size());
        assertEquals(0, api.body(api.get("/v1/vault/slots", carolToken)).path("revision").asInt());
        assertEquals(200, api.status(createVault("carol", carolToken)), "carol's own vault starts at revision 0 whatever bob has");
        assertEquals("2", TestDatabase.query("SELECT COUNT(DISTINCT user_id) FROM vault_slots").getFirst());
    }

    @Test
    void aSwitchedUserSessionCannotReadOrReplaceSlots() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        String body = "{\"targetUserId\":\"" + id("bob") + "\",\"currentAuthKey\":\"" + api.authKey("root", Api.PASSWORD) + "\"}";
        String switched = api.body(api.post("/v1/admin/switch-user", rootToken, body)).path("token").asString();
        assertEquals(403, api.status(api.get("/v1/vault/slots", switched)));
        assertEquals(403, api.status(api.put("/v1/vault/slots", switched, put("bob", switched, 1, slot("PASSWORD", 1)))));
        assertEquals(1, api.body(api.get("/v1/vault/slots", bobToken)).path("revision").asInt());
    }

    @Test
    void deletingTheAccountDeletesItsSlots() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        String delete = api.text(api.delete("/v1/admin/users/" + id("bob"), rootToken));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM vault_slots").getFirst(), delete);
    }

    // ------------------------------------------------------------------ password change with a slot

    private String changeBody(String username, String newPassword, String extra) {
        String fresh = api.newAccountJson("", "x", newPassword);
        return "{\"currentAuthKey\":\"" + api.authKey(username, Api.PASSWORD) + "\",\"salt\":\""
                + fresh.replaceAll(".*\"salt\":\"([^\"]+)\".*", "$1")
                + "\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1,\"newAuthKey\":\""
                + fresh.replaceAll(".*\"authKey\":\"([^\"]+)\".*", "$1") + "\"" + extra + "}";
    }

    private static String vaultFields(long expectedRevision, String slotJson) {
        return ",\"expectedRevision\":" + expectedRevision + ",\"vaultSlot\":" + slotJson;
    }

    private void assertPasswordUnchanged() {
        assertEquals(200, api.status(api.loginResult("bob", Api.PASSWORD)), "the old password must still work");
        assertEquals(401, api.status(api.loginResult("bob", "a much better passphrase")));
    }

    @Test
    void anAccountWithoutAVaultChangesItsPasswordAsBefore() {
        MvcResult r = api.post("/v1/auth/change-password", bobToken, changeBody("bob", "a much better passphrase", ""));
        assertEquals(200, api.status(r));
        assertEquals("{\"ok\":true}", api.text(r), "no revision field when no slot was replaced");
        assertEquals(200, api.status(api.loginResult("bob", "a much better passphrase")));
    }

    @Test
    void aPasswordChangeCarriesTheNewSlotAndBothAreStoredTogether() {
        String oldSlotId = UUID.randomUUID().toString();
        assertEquals(200, api.status(api.put("/v1/vault/slots", bobToken,
                put("bob", bobToken, 0, slot(oldSlotId, "PASSWORD", 1, randomWrapped(60))))));
        String newSlotId = UUID.randomUUID().toString();
        String newWrapped = randomWrapped(60);
        MvcResult r = api.post("/v1/auth/change-password", bobToken,
                changeBody("bob", "a much better passphrase", vaultFields(1, slot(newSlotId, "PASSWORD", 1, newWrapped))));
        assertEquals(200, api.status(r), api.text(r));
        assertEquals(2, api.body(r).path("revision").asInt());
        assertEquals(200, api.status(api.loginResult("bob", "a much better passphrase")));

        // Read it back with a fresh session (the others were revoked).
        String token = api.body(api.loginResult("bob", "a much better passphrase")).path("token").asString();
        JsonNode read = api.body(api.get("/v1/vault/slots", token));
        assertEquals(2, read.path("revision").asInt());
        assertEquals(1, read.path("slots").size());
        assertEquals(newSlotId, read.path("slots").get(0).path("slotId").asString());
        assertEquals(newWrapped, read.path("slots").get(0).path("wrapped").asString());
    }

    @Test
    void aRecoverySlotSurvivesAPasswordChange() {
        String recovery = slot("RECOVERY", 1);
        assertEquals(200, api.status(api.put("/v1/vault/slots", bobToken, put("bob", bobToken, 0, slot("PASSWORD", 1), recovery))));
        assertEquals(200, api.status(api.post("/v1/auth/change-password", bobToken,
                changeBody("bob", "a much better passphrase", vaultFields(1, slot("PASSWORD", 1))))));
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM vault_slots WHERE slot_type='RECOVERY'").getFirst());
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM vault_slots WHERE slot_type='PASSWORD'").getFirst());
        assertEquals("2", TestDatabase.query("SELECT COUNT(*) FROM vault_slots WHERE revision=2").getFirst(), "every row carries the new revision");
    }

    @Test
    void withAVaultThePasswordCannotBeChangedWithoutTheSlot() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        MvcResult r = api.post("/v1/auth/change-password", bobToken, changeBody("bob", "a much better passphrase", ""));
        assertEquals(400, api.status(r));
        assertEquals("vault_slot_required", error(r));
        assertPasswordUnchanged();
        // Only one of the two fields is not enough either.
        assertEquals(400, api.status(api.post("/v1/auth/change-password", bobToken,
                changeBody("bob", "a much better passphrase", ",\"expectedRevision\":1"))));
        assertEquals(400, api.status(api.post("/v1/auth/change-password", bobToken,
                changeBody("bob", "a much better passphrase", ",\"vaultSlot\":" + slot("PASSWORD", 1)))));
        assertPasswordUnchanged();
    }

    @Test
    void aStaleRevisionDuringAPasswordChangeLeavesThePasswordAlone() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        MvcResult r = api.post("/v1/auth/change-password", bobToken,
                changeBody("bob", "a much better passphrase", vaultFields(7, slot("PASSWORD", 1))));
        assertEquals(409, api.status(r));
        assertEquals("vault_conflict", error(r));
        assertPasswordUnchanged();
        assertEquals(1, api.body(api.get("/v1/vault/slots", bobToken)).path("revision").asInt());
    }

    @Test
    void aWrongKindOrVersionOfSlotDuringAPasswordChangeLeavesEverythingAlone() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        for (String bad : new String[]{slot("RECOVERY", 1), slot("PASSWORD", 2), slot("DEVICE", 1)}) {
            assertEquals(400, api.status(api.post("/v1/auth/change-password", bobToken,
                    changeBody("bob", "a much better passphrase", vaultFields(1, bad)))), bad);
        }
        assertPasswordUnchanged();
        assertEquals(1, api.body(api.get("/v1/vault/slots", bobToken)).path("revision").asInt());
    }

    @Test
    void aSlotWithoutAVaultIsRefused() {
        assertEquals(400, api.status(api.post("/v1/auth/change-password", bobToken,
                changeBody("bob", "a much better passphrase", vaultFields(0, slot("PASSWORD", 1))))));
        assertEquals(400, api.status(api.post("/v1/auth/change-password", bobToken,
                changeBody("bob", "a much better passphrase", ",\"expectedRevision\":0"))));
        assertPasswordUnchanged();
    }

    @Test
    void aWrongCurrentPasswordStoresNeitherTheCredentialsNorTheSlot() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        String body = changeBody("bob", "a much better passphrase", vaultFields(1, slot("PASSWORD", 1)))
                .replaceFirst("\"currentAuthKey\":\"[^\"]+\"", "\"currentAuthKey\":\"" + api.authKey("bob", "wrong guess") + "\"");
        assertEquals(401, api.status(api.post("/v1/auth/change-password", bobToken, body)));
        assertEquals(1, api.body(api.get("/v1/vault/slots", bobToken)).path("revision").asInt());
        assertPasswordUnchanged();
    }

    @Test
    void theSlotRevisionNeverMovesBackwards() {
        assertEquals(200, api.status(createVault("bob", bobToken)));
        assertEquals(200, api.status(api.post("/v1/auth/change-password", bobToken,
                changeBody("bob", "a much better passphrase", vaultFields(1, slot("PASSWORD", 1))))));
        String token = api.body(api.loginResult("bob", "a much better passphrase")).path("token").asString();
        MvcResult old = api.put("/v1/vault/slots", token, "{\"currentAuthKey\":\"" + api.authKey("bob", "a much better passphrase")
                + "\",\"expectedRevision\":1,\"slots\":[" + slot("PASSWORD", 1) + "]}");
        assertEquals(409, api.status(old), "a computer that still holds revision 1 is told it is stale");
        assertNotEquals(401, api.status(old));
    }
}
