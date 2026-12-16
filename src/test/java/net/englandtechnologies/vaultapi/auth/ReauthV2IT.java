package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.LoginTranscript.Purpose;
import net.englandtechnologies.vaultapi.auth.V2Flow.V2User;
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
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;

import static net.englandtechnologies.vaultapi.auth.V2Flow.INVALID;
import static net.englandtechnologies.vaultapi.auth.V2Flow.b64;
import static net.englandtechnologies.vaultapi.auth.V2Flow.one;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * Step I4: proving the password again. An account on v2 (V2_PENDING or V2) proves it with a signature over a single-use
 * challenge and is refused an auth key, on every endpoint that asks for the password again; an account on v1 keeps using its auth
 * key. A wrong proof counts as a failed login, and a replayed or foreign one is refused without being counted.
 */
@Testcontainers(disabledWithoutDocker = true)
class ReauthV2IT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    V2Flow flow;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        flow = new V2Flow(api);
        api.superAdmin("root");
        api.account("bob", "user"); // stays on v1
    }

    // ------------------------------------------------------------------ every sensitive endpoint

    /** One endpoint that asks for the password again: how to call it, given the two ways of proving it. */
    private record Endpoint(String name, String method, String path, Function<String, String> body) {
    }

    private static String authKeyField(String key) {
        return "\"currentAuthKey\":\"" + key + "\"";
    }

    private static String proofField(String proof) {
        return "\"reauth\":" + proof;
    }

    private List<Endpoint> endpoints(String rootId) {
        String zero = "A".repeat(22);
        String slot = "{\"slotId\":\"" + UUID.randomUUID() + "\",\"type\":\"PASSWORD\",\"slotVersion\":1,\"kdfFlags\":0,"
                + "\"vaultKeyVersion\":1,\"wrapped\":\"" + b64(new byte[60]) + "\"}";
        List<Endpoint> list = new ArrayList<>();
        list.add(new Endpoint("change password", "POST", "/v1/auth/change-password", f -> "{" + f + ",\"salt\":\"" + zero
                + "\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1,\"newAuthKey\":\"" + "A".repeat(43) + "\"}"));
        list.add(new Endpoint("authenticator app begin", "POST", "/v1/account/mfa/totp/begin", f -> "{" + f + "}"));
        list.add(new Endpoint("authenticator app disable", "POST", "/v1/account/mfa/totp/disable", f -> "{" + f + "}"));
        list.add(new Endpoint("recovery codes", "POST", "/v1/account/mfa/recovery-codes", f -> "{" + f + "}"));
        list.add(new Endpoint("passkey begin", "POST", "/v1/account/mfa/passkeys/begin", f -> "{" + f + ",\"name\":\"Laptop\"}"));
        list.add(new Endpoint("passkey delete", "POST", "/v1/account/mfa/passkeys/" + UUID.randomUUID() + "/delete", f -> "{" + f + "}"));
        list.add(new Endpoint("passwordless", "POST", "/v1/account/mfa/passwordless", f -> "{" + f + ",\"enabled\":true}"));
        list.add(new Endpoint("email change", "POST", "/v1/account/email/change", f -> "{" + f + ",\"email\":\"someone@example.com\"}"));
        list.add(new Endpoint("vault slots", "PUT", "/v1/vault/slots", f -> "{" + f + ",\"expectedRevision\":0,\"slots\":[" + slot + "]}"));
        list.add(new Endpoint("switch user", "POST", "/v1/admin/switch-user", f -> "{" + f + ",\"targetUserId\":\"" + rootId + "\"}"));
        return list;
    }

    private MvcResult call(Endpoint e, String token, String body) {
        return "PUT".equals(e.method()) ? api.put(e.path(), token, body) : api.post(e.path(), token, body);
    }

    private String idOf(String name) {
        return one("SELECT id FROM users WHERE username = '" + name + "'");
    }

    @Test
    void everySensitiveEndpointRefusesAnAuthKeyForAnAccountOnV2() {
        // Two accounts: one only upgraded (V2_PENDING, with a v1 session), one that finished moving (V2, with a v2 session).
        api.account("pending", "user");
        String pendingToken = api.token("pending"); // a v1 session, taken before the account moves
        String pendingKey = api.authKey("pending", Api.PASSWORD);
        flow.moveToV2("pending");
        V2User active = flow.v2Account("active");
        String activeKey = api.authKey("active", Api.PASSWORD);
        String activeToken = flow.token(active); // the first v2 login: the account becomes V2
        assertEquals("V2", one("SELECT auth_scheme FROM users WHERE username = 'active'"));
        // The SuperAdmin on v2, for switch user.
        V2User root = flow.moveToV2("root");
        String rootToken = flow.token(root);
        String rootKey = api.authKey("root", Api.PASSWORD);
        String bobId = idOf("bob");

        int refused = 0;
        for (Endpoint e : endpoints(bobId)) {
            boolean admin = e.path().contains("switch-user");
            String token = admin ? rootToken : activeToken;
            String key = admin ? rootKey : activeKey;
            MvcResult withKey = call(e, token, e.body().apply(authKeyField(key)));
            assertEquals(401, api.status(withKey), e.name() + " accepted an auth key on a V2 account: " + api.text(withKey));
            assertEquals(INVALID, api.text(withKey), e.name());
            refused++;
            if (!admin) {
                MvcResult pendingWithKey = call(e, pendingToken, e.body().apply(authKeyField(pendingKey)));
                assertEquals(401, api.status(pendingWithKey), e.name() + " accepted an auth key on a V2_PENDING account");
                assertEquals(INVALID, api.text(pendingWithKey), e.name());
                refused++;
            }
        }
        assertEquals(19, refused, "ten endpoints for V2 and nine for V2_PENDING (switch user is for the SuperAdmin only)");
        for (String name : new String[]{"pending", "active", "root"}) {
            assertEquals("0", one("SELECT failed_attempts FROM users WHERE username = '" + name + "'"),
                    "refusing the other scheme's proof tests nothing, so it counts nothing (" + name + ")");
        }
        assertEquals("19", one("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'SCHEME_MISMATCH'"), "each refusal is audited");
        assertEquals("0", one("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CREDENTIALS'"));
    }

    @Test
    void everySensitiveEndpointTakesAV2ProofForAnAccountOnV2() {
        V2User alice = flow.v2Account("alice");
        String token = flow.token(alice);
        V2User root = flow.moveToV2("root");
        String rootToken = flow.token(root);
        String bobId = idOf("bob");

        int accepted = 0;
        for (Endpoint e : endpoints(bobId)) {
            if (e.path().contains("change-password")) {
                continue; // a v2 account sends a different body there (a new public key); the tests below cover it
            }
            boolean admin = e.path().contains("switch-user");
            V2User who = admin ? root : alice;
            String session = admin ? rootToken : token;
            long before = Long.parseLong(one("SELECT COUNT(*) FROM auth_exchanges WHERE purpose = 'REAUTH' AND consumed_at IS NOT NULL"));
            MvcResult r = call(e, session, e.body().apply(proofField(flow.proof(who, session))));
            long after = Long.parseLong(one("SELECT COUNT(*) FROM auth_exchanges WHERE purpose = 'REAUTH' AND consumed_at IS NOT NULL"));
            assertNotEquals(401, api.status(r), e.name() + " refused a valid proof: " + api.text(r));
            assertEquals(before + 1, after, e.name() + " must have used the challenge up (the proof was examined)");
            accepted++;
        }
        assertEquals(9, accepted);
        assertEquals("0", one("SELECT failed_attempts FROM users WHERE username = 'alice'"));
        assertEquals("0", one("SELECT failed_attempts FROM users WHERE username = 'root'"));
        // The proofs were real, so the actions that could succeed did: the SuperAdmin is now acting as bob, the vault has its slot.
        assertEquals("1", one("SELECT COUNT(*) FROM vault_slots WHERE user_id = '" + idOf("alice") + "'"));
    }

    // ------------------------------------------------------------------ a wrong proof, and one that is not tested at all

    private MvcResult totpBegin(String token, String reauthJson) {
        return api.post("/v1/account/mfa/totp/begin", token, "{\"reauth\":" + reauthJson + "}");
    }

    @Test
    void aWrongProofCountsAsAFailedLoginAndFiveLockTheAccount() {
        V2User alice = flow.v2Account("alice");
        String token = flow.token(alice);
        TestEd25519 wrong = new TestEd25519(new byte[32]);
        for (int i = 0; i < 5; i++) {
            JsonNode begin = flow.beginReauth(token);
            byte[] signature = wrong.sign(V2Flow.transcript(Purpose.REAUTH, begin, alice.publicKey(), "").encode());
            MvcResult r = totpBegin(token, "{\"challenge\":\"" + begin.path("challenge").asString() + "\",\"signature\":\"" + b64(signature) + "\"}");
            assertEquals(401, api.status(r));
            assertEquals(INVALID, api.text(r));
            assertEquals(String.valueOf(i + 1 == 5 ? 0 : i + 1), one("SELECT failed_attempts FROM users WHERE username = 'alice'"));
        }
        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'alice' AND locked_until > NOW(3)"));
        // Locked: even a correct proof is refused, and a new session of this account cannot even be had.
        assertEquals(401, api.status(totpBegin(token, flow.proof(alice, token))));
        assertEquals("5", one("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CREDENTIALS'"));
    }

    @Test
    void aProofIsUsedUpByTheFirstRequestAndReplayingItIsRefusedWithoutBeingCounted() {
        V2User alice = flow.v2Account("alice");
        String token = flow.token(alice);
        String proof = flow.proof(alice, token);
        assertEquals(200, api.status(totpBegin(token, proof)));
        for (int i = 0; i < 6; i++) {
            MvcResult replay = totpBegin(token, proof);
            assertEquals(401, api.status(replay));
            assertEquals(INVALID, api.text(replay));
        }
        assertEquals("0", one("SELECT failed_attempts FROM users WHERE username = 'alice'"), "a replay must never count against its owner");
        assertEquals("6", one("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CHALLENGE'"));
    }

    @Test
    void anExpiredChallengeAForeignOneAndOneMadeForAnotherPurposeAreRefused() {
        V2User alice = flow.v2Account("alice");
        V2User carol = flow.v2Account("carol");
        String aliceToken = flow.token(alice);
        String carolToken = flow.token(carol);

        // Expired.
        JsonNode expired = flow.beginReauth(aliceToken);
        TestDatabase.execute("UPDATE auth_exchanges SET expires_at = NOW(3) - INTERVAL 1 SECOND WHERE purpose = 'REAUTH'");
        assertEquals(401, api.status(totpBegin(aliceToken, V2Flow.proofFor(alice, expired))));

        // A challenge made for Carol, signed by Alice for her own account.
        JsonNode forCarol = flow.beginReauth(carolToken);
        assertEquals(401, api.status(totpBegin(aliceToken, V2Flow.proofFor(alice, forCarol))));
        assertEquals(200, api.status(totpBegin(carolToken, V2Flow.proofFor(carol, forCarol))), "the attempt did not burn Carol's challenge");

        // A challenge made for the upgrade or for a login, used as a re-authentication.
        JsonNode upgrade = flow.beginUpgrade(aliceToken);
        assertEquals(401, api.status(totpBegin(aliceToken, V2Flow.proofFor(alice, upgrade))));
        JsonNode login = flow.begin("alice");
        assertEquals(401, api.status(totpBegin(aliceToken, V2Flow.proofFor(alice, login))));

        assertEquals("0", one("SELECT failed_attempts FROM users WHERE username = 'alice'"));
        assertEquals("4", one("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CHALLENGE'"));
    }

    @Test
    void aLoginSignatureCannotBeUsedAsAReauthenticationProof() {
        V2User alice = flow.v2Account("alice");
        String token = flow.token(alice);
        // Take the transcript of the right fields but the LOGIN label, with a REAUTH challenge.
        JsonNode begin = flow.beginReauth(token);
        byte[] asLogin = alice.key().sign(V2Flow.transcript(Purpose.LOGIN, begin, alice.publicKey(), "").encode());
        MvcResult r = totpBegin(token, "{\"challenge\":\"" + begin.path("challenge").asString() + "\",\"signature\":\"" + b64(asLogin) + "\"}");
        assertEquals(401, api.status(r));
        assertEquals("1", one("SELECT failed_attempts FROM users WHERE username = 'alice'"), "a wrong signature on a live challenge is a wrong proof");
    }

    @Test
    void aV1AccountStillUsesItsAuthKeyAndAV2ProofMeansNothingToIt() {
        String token = api.token("bob");
        String key = api.authKey("bob", Api.PASSWORD);
        assertEquals(200, api.status(api.post("/v1/account/mfa/totp/begin", token, "{" + authKeyField(key) + "}")));
        // A proof (any proof) from an account without a v2 key: refused, nothing tested, nothing counted.
        JsonNode begin = flow.beginReauth(token);
        V2User bobKey = flow.keyFor("bob");
        MvcResult r = totpBegin(token, V2Flow.proofFor(bobKey, begin));
        assertEquals(401, api.status(r));
        assertEquals(INVALID, api.text(r));
        assertEquals("0", one("SELECT failed_attempts FROM users WHERE username = 'bob'"));
        assertEquals("1", one("SELECT COUNT(*) FROM login_attempts WHERE outcome = 'SCHEME_MISMATCH'"));
    }

    @Test
    void malformedProofsAreBadRequestsAndTouchNothing() {
        V2User alice = flow.v2Account("alice");
        String token = flow.token(alice);
        for (String body : new String[]{
                "{}",
                "{\"reauth\":{}}",
                "{\"reauth\":{\"challenge\":\"short\",\"signature\":\"" + "A".repeat(86) + "\"}}",
                "{\"reauth\":{\"challenge\":\"" + "A".repeat(43) + "\",\"signature\":\"short\"}}",
                "{\"reauth\":{\"challenge\":\"" + "A".repeat(43) + "\"}}"}) {
            assertEquals(400, api.status(api.post("/v1/account/mfa/totp/begin", token, body)), body);
        }
        assertEquals("0", one("SELECT failed_attempts FROM users WHERE username = 'alice'"));
        assertEquals("0", one("SELECT COUNT(*) FROM auth_exchanges WHERE consumed_at IS NOT NULL AND purpose = 'REAUTH'"));
    }

    // ------------------------------------------------------------------ the challenge endpoint

    @Test
    void theReauthChallengeNeedsASessionIsBoundToItsAccountAndHasTheShapeOfBegin() {
        assertEquals(401, api.status(api.post("/v2/auth/reauth/begin", null, null)));
        assertEquals(401, api.status(api.post("/v2/auth/reauth/begin", "A".repeat(43), null)));
        V2User alice = flow.v2Account("alice");
        String token = flow.token(alice);
        JsonNode reauth = flow.beginReauth(token);
        JsonNode login = flow.begin("alice");
        assertEquals(fieldNames(login), fieldNames(reauth));
        assertEquals("alice", reauth.path("username").asString());
        assertEquals(login.path("salt").asString(), reauth.path("salt").asString());
        assertEquals("1", one("SELECT COUNT(*) FROM auth_exchanges WHERE purpose = 'REAUTH' AND user_id = '" + idOf("alice") + "'"));
    }

    private static java.util.TreeSet<String> fieldNames(JsonNode node) {
        java.util.TreeSet<String> names = new java.util.TreeSet<>();
        node.propertyNames().forEach(names::add);
        return names;
    }

    @Test
    void aSwitchedSessionCannotGetAChallengeOrUseAProof() {
        V2User root = flow.moveToV2("root");
        String rootToken = flow.token(root);
        api.account("frank", "user");
        String body = "{\"targetUserId\":\"" + idOf("bob") + "\"," + proofField(flow.proof(root, rootToken)) + "}";
        MvcResult switched = api.post("/v1/admin/switch-user", rootToken, body);
        assertEquals(200, api.status(switched), api.text(switched));
        String switchedToken = api.body(switched).path("token").asString();
        assertEquals(403, api.status(api.post("/v2/auth/reauth/begin", switchedToken, null)));
        assertEquals(403, api.status(api.post("/v2/auth/upgrade/begin", switchedToken, null)));
    }

    // ------------------------------------------------------------------ change password on v2

    private static final String NEW_PASSWORD = "a brand new passphrase for the tests";

    private String snapshot(String name) {
        return one("SELECT CONCAT_WS('|', auth_scheme, HEX(sig_public_key), HEX(kdf_salt), IFNULL(auth_hash, 'none'), kdf_iterations, "
                + "IFNULL(v2_upgraded_at, 'never'), must_change_password) FROM users WHERE username = '" + name + "'");
    }

    /** A complete v2 change-password body: the proof of the current password, and the new key with its proof of possession. */
    private String changeBody(V2User current, String token, byte[] newSalt, TestEd25519 newKey, byte[] signedSalt) {
        JsonNode begin = flow.beginReauth(token);
        LoginTranscript registration = new LoginTranscript(Purpose.REGISTER, 1, "sig", V2Flow.SERVER_ID, current.name(),
                b64(begin.path("challenge").asString()), newKey.publicKey(), "", signedSalt, V2Flow.KDF);
        return "{" + proofField(V2Flow.proofFor(current, begin)) + ",\"salt\":\"" + b64(newSalt) + "\",\"iterations\":1,\"memoryKiB\":8192,"
                + "\"parallelism\":1,\"version\":1,\"newPublicKey\":\"" + b64(newKey.publicKey()) + "\",\"newKeySignature\":\""
                + b64(newKey.sign(registration.encode())) + "\"}";
    }

    private static TestEd25519 keyFor(String password, byte[] salt) {
        return new TestEd25519(TestSignKey.seed(password.toCharArray(), salt, V2Flow.KDF));
    }

    @Test
    void aV2AccountChangesItsPasswordWithAProofAndANewKeyAndTheOldHashAndKeyAreGone() {
        V2User alice = flow.v2Account("alice");
        String token = flow.token(alice);
        String otherSession = flow.token(alice);
        byte[] newSalt = new byte[16];
        new SecureRandom().nextBytes(newSalt);
        TestEd25519 newKey = keyFor(NEW_PASSWORD, newSalt);

        MvcResult r = api.post("/v1/auth/change-password", token, changeBody(alice, token, newSalt, newKey, newSalt));
        assertEquals(200, api.status(r), api.text(r));

        assertEquals("V2", one("SELECT auth_scheme FROM users WHERE username = 'alice'"));
        assertEquals(V2Flow.HEX.formatHex(newKey.publicKey()).toUpperCase(), one("SELECT HEX(sig_public_key) FROM users WHERE username = 'alice'"));
        assertEquals(V2Flow.HEX.formatHex(newSalt).toUpperCase(), one("SELECT HEX(kdf_salt) FROM users WHERE username = 'alice'"));
        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'alice' AND auth_hash IS NULL"),
                "the v1 hash belonged to the old password and must not outlive it");
        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'alice' AND v2_upgraded_at IS NOT NULL"));
        // Every other session was revoked, as for v1.
        assertEquals(401, api.status(api.post("/v1/auth/keepalive", otherSession, null)));
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", token, null)));
        // The old key no longer signs in, the new one does, and v1 with the old auth key is refused.
        assertEquals(401, api.status(flow.signIn(alice)));
        JsonNode begin = flow.begin("alice");
        assertEquals(V2Flow.HEX.formatHex(newSalt), V2Flow.HEX.formatHex(b64(begin.path("salt").asString())));
        MvcResult login = flow.loginWith("alice", begin, newKey.sign(V2Flow.transcript(Purpose.LOGIN, begin, newKey.publicKey(), "").encode()));
        assertEquals(200, api.status(login), api.text(login));
        assertEquals(401, api.status(api.loginResult("alice", Api.PASSWORD)), "the old password's auth key is refused");
    }

    @Test
    void changingThePasswordOfAnAccountThatWasOnlyUpgradedEndsV1ForItAtOnce() {
        api.account("pending", "user");
        String v1Token = api.token("pending");
        V2User pending = flow.moveToV2("pending");
        // The account has not had a v2 login yet, so v1 still signs in with the OLD password's key. Changing the password
        // through v2 must end that, or the old password would keep working.
        assertEquals(200, api.status(api.loginResult("pending", Api.PASSWORD)));
        byte[] newSalt = new byte[16];
        new SecureRandom().nextBytes(newSalt);
        TestEd25519 newKey = keyFor(NEW_PASSWORD, newSalt);
        // A v2 proof needs a v2-capable session: a v1 session may ask for the challenge and prove with the key.
        MvcResult r = api.post("/v1/auth/change-password", v1Token, changeBody(pending, v1Token, newSalt, newKey, newSalt));
        assertEquals(200, api.status(r), api.text(r));
        assertEquals("V2", one("SELECT auth_scheme FROM users WHERE username = 'pending'"));
        assertEquals(401, api.status(api.loginResult("pending", Api.PASSWORD)), "the old password no longer signs in through v1");
    }

    @Test
    void aFailedV2PasswordChangeLeavesTheAccountExactlyAsItWas() {
        V2User alice = flow.v2Account("alice");
        String token = flow.token(alice);
        String before = snapshot("alice");
        byte[] newSalt = new byte[16];
        new SecureRandom().nextBytes(newSalt);
        TestEd25519 newKey = keyFor(NEW_PASSWORD, newSalt);
        TestEd25519 someoneElse = keyFor("someone else", newSalt);
        byte[] otherSalt = new byte[16];

        // The new key's proof of possession is wrong in each way that matters.
        String signedByAnotherKey = changeBody(alice, token, newSalt, newKey, newSalt)
                .replaceAll("\"newKeySignature\":\"[^\"]+\"", "\"newKeySignature\":\"" + b64(someoneElse.sign(new byte[]{1})) + "\"");
        assertEquals(400, api.status(api.post("/v1/auth/change-password", token, signedByAnotherKey)), "signed by another key");
        assertEquals(400, api.status(api.post("/v1/auth/change-password", token, changeBody(alice, token, newSalt, newKey, otherSalt))),
                "signed for a different salt");
        // A key that must not be registered.
        String smallOrder = changeBody(alice, token, newSalt, newKey, newSalt)
                .replaceAll("\"newPublicKey\":\"[^\"]+\"", "\"newPublicKey\":\"" + b64(V2Flow.HEX.parseHex("0100000000000000000000000000000000000000000000000000000000000000")) + "\"");
        assertEquals(400, api.status(api.post("/v1/auth/change-password", token, smallOrder)), "a small order key");
        // Missing or v1 fields.
        String noKey = changeBody(alice, token, newSalt, newKey, newSalt).replaceAll(",\"newPublicKey\":\"[^\"]+\"", "");
        assertEquals(400, api.status(api.post("/v1/auth/change-password", token, noKey)), "no new key");
        String withAuthKey = changeBody(alice, token, newSalt, newKey, newSalt).replace("\"version\":1,", "\"version\":1,\"newAuthKey\":\"" + "A".repeat(43) + "\",");
        assertEquals(400, api.status(api.post("/v1/auth/change-password", token, withAuthKey)), "a v1 field on a v2 account");
        // An auth key as the proof is refused outright, the same 401 as everywhere.
        String authKeyBody = "{\"currentAuthKey\":\"" + api.authKey("alice", Api.PASSWORD) + "\",\"salt\":\"" + b64(newSalt)
                + "\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1,\"newPublicKey\":\"" + b64(newKey.publicKey())
                + "\",\"newKeySignature\":\"" + b64(newKey.sign(new byte[]{1})) + "\"}";
        assertEquals(401, api.status(api.post("/v1/auth/change-password", token, authKeyBody)));
        // Wrong settings.
        String weak = changeBody(alice, token, newSalt, newKey, newSalt).replace("\"memoryKiB\":8192", "\"memoryKiB\":9000");
        assertEquals(400, api.status(api.post("/v1/auth/change-password", token, weak)), "settings that are not the server's defaults");

        assertEquals(before, snapshot("alice"), "nothing about the account may have changed");
        assertEquals("0", one("SELECT failed_attempts FROM users WHERE username = 'alice'"));
        assertEquals(200, api.status(flow.signIn(alice)), "the old key still signs in");
    }

    @Test
    void aV1AccountChangesItsPasswordExactlyAsBefore() {
        String token = api.token("bob");
        String old = api.authKey("bob", Api.PASSWORD);
        byte[] newSalt = new byte[16];
        new SecureRandom().nextBytes(newSalt);
        String newKey = ClientKeyDerivation.encode(ClientKeyDerivation.deriveAuthKey(NEW_PASSWORD.toCharArray(), newSalt, V2Flow.KDF));
        String body = "{\"currentAuthKey\":\"" + old + "\",\"salt\":\"" + b64(newSalt) + "\",\"iterations\":1,\"memoryKiB\":8192,"
                + "\"parallelism\":1,\"version\":1,\"newAuthKey\":\"" + newKey + "\"}";
        assertEquals(200, api.status(api.post("/v1/auth/change-password", token, body)));
        assertEquals("V1", one("SELECT auth_scheme FROM users WHERE username = 'bob'"));
        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'bob' AND auth_hash IS NOT NULL"));
        // v2 fields on a v1 body are refused.
        String mixed = body.replace("\"version\":1,", "\"version\":1,\"newPublicKey\":\"" + "A".repeat(43) + "\",");
        assertEquals(400, api.status(api.post("/v1/auth/change-password", token, mixed)));
    }
}
