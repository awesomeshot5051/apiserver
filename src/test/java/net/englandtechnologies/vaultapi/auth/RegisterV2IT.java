package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.LoginTranscript.Purpose;
import net.englandtechnologies.vaultapi.sessionBinding.TestDpop;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;

import java.util.HexFormat;

import static net.englandtechnologies.vaultapi.auth.V2Flow.INVALID;
import static net.englandtechnologies.vaultapi.auth.V2Flow.KDF;
import static net.englandtechnologies.vaultapi.auth.V2Flow.SERVER_ID;
import static net.englandtechnologies.vaultapi.auth.V2Flow.b64;
import static net.englandtechnologies.vaultapi.auth.V2Flow.one;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Creating accounts that sign in with the v2 login from the start: the key proves it is held with a signature over a transcript that
 * holds the server's name, the username, the salt and cost, and a single-use challenge. Every proof failure is the same uniform
 * refusal, no auth key exists anywhere, and the registration rules (mode, limits, email, reserved names) are the old ones.
 */
@Testcontainers(disabledWithoutDocker = true)
class RegisterV2IT extends IntegrationTest {

    private static final String PASSWORD = "newcomer-password-1";
    private static final HexFormat HEX = HexFormat.of();

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    String root;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        root = api.token("root");
        setMode("OPEN");
    }

    private void setMode(String mode) {
        assertEquals(200, api.status(api.put("/v1/system/registration", root, "{\"mode\":\"" + mode + "\"}")));
    }

    /** What a client holds before it registers: a salt, the key its password gives for that salt, and the challenge. */
    private record Attempt(String username, byte[] salt, TestEd25519 key, JsonNode begin) {
        byte[] publicKey() {
            return key.publicKey();
        }

        byte[] challenge() {
            return V2Flow.b64(begin.path("challenge").asString());
        }
    }

    private Attempt attempt(String username) {
        MvcResult r = api.post("/v2/auth/register/begin", null, "{\"username\":\"" + username + "\"}");
        assertEquals(200, api.status(r), api.text(r));
        byte[] salt = new byte[16];
        new java.security.SecureRandom().nextBytes(salt);
        return new Attempt(username, salt, new TestEd25519(TestSignKey.seed(PASSWORD.toCharArray(), salt, KDF)), api.body(r));
    }

    private byte[] sign(Attempt a, byte[] challenge, byte[] publicKey, String thumbprint, byte[] salt, KdfParams kdf) {
        return a.key().sign(new LoginTranscript(Purpose.REGISTER, 1, "sig", a.begin().path("serverId").asString(),
                a.begin().path("username").asString(), challenge, publicKey, thumbprint, salt, kdf).encode());
    }

    private String body(Attempt a, String email, byte[] signature) {
        return "{\"username\":\"" + a.username() + "\",\"displayName\":\"New Person\",\"email\":\"" + email + "\",\"salt\":\"" + b64(a.salt())
                + "\",\"iterations\":" + KDF.iterations() + ",\"memoryKiB\":" + KDF.memoryKib() + ",\"parallelism\":" + KDF.parallelism()
                + ",\"version\":" + KDF.version() + ",\"publicKey\":\"" + b64(a.publicKey()) + "\",\"challenge\":\""
                + a.begin().path("challenge").asString() + "\",\"signature\":\"" + b64(signature) + "\"}";
    }

    private MvcResult register(Attempt a, String email) {
        return api.post("/v2/auth/register", null, body(a, email, sign(a, a.challenge(), a.publicKey(), "", a.salt(), KDF)));
    }

    private static String q(String sql) {
        return TestDatabase.query(sql).getFirst();
    }

    // ------------------------------------------------------------------ the happy path

    @Test
    void anAccountIsCreatedAsV2WithNoAuthHashAndSignsInWithV2Only() {
        Attempt a = attempt("newcomer");
        assertEquals(SERVER_ID, a.begin().path("serverId").asString());
        assertEquals("newcomer", a.begin().path("username").asString());

        MvcResult r = register(a, "newcomer@example.test");

        assertEquals(200, api.status(r), api.text(r));
        assertEquals("ACTIVE", api.body(r).path("status").asString());
        assertEquals("V2", q("SELECT auth_scheme FROM users WHERE username = 'newcomer'"));
        assertEquals("1", q("SELECT COUNT(*) FROM users WHERE username = 'newcomer' AND auth_hash IS NULL"), "no v1 hash anywhere");
        assertEquals(HEX.formatHex(a.publicKey()).toUpperCase(), q("SELECT HEX(sig_public_key) FROM users WHERE username = 'newcomer'"));
        assertEquals(HEX.formatHex(a.salt()).toUpperCase(), q("SELECT HEX(kdf_salt) FROM users WHERE username = 'newcomer'"));
        assertEquals("newcomer@example.test", q("SELECT email FROM users WHERE username = 'newcomer'"));
        assertEquals("0", q("SELECT must_change_password FROM users WHERE username = 'newcomer'"));
        assertEquals("1", q("SELECT COUNT(*) FROM user_templates ut JOIN attribute_templates t ON t.id = ut.template_id JOIN users u ON u.id = ut.user_id "
                + "WHERE u.username = 'newcomer' AND t.name = 'user'"));

        V2Flow flow = new V2Flow(api);
        V2Flow.V2User user = new V2Flow.V2User("newcomer", a.key(), a.publicKey());
        assertEquals(200, api.status(flow.signIn(user)), "the new account signs in with its key");
        MvcResult v1 = api.post("/v1/auth/login", null, "{\"username\":\"newcomer\",\"authKey\":\"" + api.authKey("newcomer", PASSWORD) + "\"}");
        assertEquals(401, api.status(v1), "and has no old login at all");
        assertEquals(INVALID, api.text(v1));
    }

    @Test
    void theSameRulesAsTheOldRegistrationApply() {
        setMode("APPROVAL");
        MvcResult pending = register(attempt("waiting"), "waiting@example.test");
        assertEquals("PENDING", api.body(pending).path("status").asString());
        assertEquals("PENDING", q("SELECT status FROM users WHERE username = 'waiting'"));
        assertEquals(INVALID, api.text(new V2Flow(api).signIn(new V2Flow.V2User("waiting", attempt("xyz").key(), new byte[32]))));

        setMode("DISABLED");
        Attempt closed = attempt("closed");
        MvcResult refused = register(closed, "closed@example.test");
        assertEquals(403, api.status(refused));
        assertEquals("{\"ok\":false,\"error\":\"registration_closed\"}", api.text(refused));
    }

    @Test
    void aRoleInTheRequestIsRefusedByTheStrictReaderSoRegistrationNeverMakesAnAdmin() {
        Attempt a = attempt("sneaky");
        String withRole = body(a, "sneaky@example.test", sign(a, a.challenge(), a.publicKey(), "", a.salt(), KDF)).replace("{", "{\"role\":\"ADMIN\",");
        assertEquals(400, api.status(api.post("/v2/auth/register", null, withRole)));
        assertEquals("0", q("SELECT COUNT(*) FROM users WHERE username = 'sneaky'"));
    }

    // ------------------------------------------------------------------ the proof

    @Test
    void everyProofFailureIsTheSameUniformRefusalAndCreatesNothing() {
        Attempt a = attempt("mallory");
        byte[] good = sign(a, a.challenge(), a.publicKey(), "", a.salt(), KDF);
        TestEd25519 other = new TestEd25519(new byte[32]);
        byte[] otherSalt = new byte[16];
        String[] failures = {
                // a signature by another key
                body(a, "m1@example.test", other.sign(new byte[10])),
                // a signature over another salt, another cost, another challenge, another thumbprint
                body(a, "m2@example.test", sign(a, a.challenge(), a.publicKey(), "", otherSalt, KDF)),
                body(a, "m3@example.test", sign(a, a.challenge(), a.publicKey(), "", a.salt(), new KdfParams(1, 2, 8192, 1))),
                body(a, "m4@example.test", sign(a, new byte[32], a.publicKey(), "", a.salt(), KDF)),
                body(a, "m5@example.test", sign(a, a.challenge(), a.publicKey(), "A".repeat(43), a.salt(), KDF)),
                // a signature that is right for another key
                body(a, "m6@example.test", sign(a, a.challenge(), other.publicKey(), "", a.salt(), KDF)),
                // a challenge that was never handed out
                body(a, "m7@example.test", good).replace(a.begin().path("challenge").asString(), b64(new byte[32])),
        };
        for (String failure : failures) {
            MvcResult r = api.post("/v2/auth/register", null, failure);
            assertEquals(401, api.status(r), failure);
            assertEquals(INVALID, api.text(r));
        }
        assertEquals("0", q("SELECT COUNT(*) FROM users WHERE username = 'mallory'"));
        // The first failure burned the real challenge: even the right signature cannot use it now.
        assertEquals(401, api.status(api.post("/v2/auth/register", null, body(a, "m8@example.test", good))));
        assertEquals("0", q("SELECT COUNT(*) FROM users WHERE username = 'mallory'"));
    }

    @Test
    void aChallengeWorksOnceAndOnlyForItsNameAndPurpose() {
        Attempt a = attempt("once");
        assertEquals(200, api.status(register(a, "once@example.test")));
        assertEquals(401, api.status(register(a, "once2@example.test")), "used");

        Attempt forAlice = attempt("alicia");
        Attempt asBob = new Attempt("bobby", forAlice.salt(), forAlice.key(), forAlice.begin());
        MvcResult stolen = api.post("/v2/auth/register", null, body(asBob, "bobby@example.test", sign(asBob, asBob.challenge(), asBob.publicKey(), "", asBob.salt(), KDF)));
        assertEquals(401, api.status(stolen), "a challenge made for another name");

        // a challenge handed out for signing in is no good for registering
        api.account("victor", "user");
        JsonNode login = api.body(api.post("/v2/auth/begin", null, "{\"username\":\"victor\",\"schemes\":[\"sig\"]}"));
        Attempt wrong = attempt("victor2");
        MvcResult crossed = api.post("/v2/auth/register", null, body(wrong, "v2@example.test", sign(wrong, V2Flow.b64(login.path("challenge").asString()), wrong.publicKey(), "", wrong.salt(), KDF))
                .replace(wrong.begin().path("challenge").asString(), login.path("challenge").asString()));
        assertEquals(401, api.status(crossed));
    }

    @Test
    void anExpiredChallengeIsRefused() {
        Attempt a = attempt("late");
        TestDatabase.execute("UPDATE auth_exchanges SET expires_at = NOW(3) - INTERVAL 1 SECOND");
        assertEquals(401, api.status(register(a, "late@example.test")));
    }

    @Test
    void theInstallKeyThumbprintOfTheRequestIsPartOfWhatIsSigned() {
        TestDpop install = new TestDpop();
        Attempt a = attempt("bound");
        // Signed as if unbound, sent with a proof: refused. Signed with the proof's thumbprint: accepted.
        String unboundSignature = body(a, "b1@example.test", sign(a, a.challenge(), a.publicKey(), "", a.salt(), KDF));
        assertEquals(401, api.status(install.send(api, "POST", "/v2/auth/register", null, unboundSignature)));
        Attempt again = attempt("bound");
        String boundSignature = body(again, "b2@example.test", sign(again, again.challenge(), again.publicKey(), install.thumbprint(), again.salt(), KDF));
        assertEquals(200, api.status(install.send(api, "POST", "/v2/auth/register", null, boundSignature)));
    }

    @Test
    void aHostilePublicKeyIsABadRequest() {
        Attempt a = attempt("hostile");
        for (byte[] bad : new byte[][]{new byte[32], HEX.parseHex("0100000000000000000000000000000000000000000000000000000000000000"),
                HEX.parseHex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), new byte[31]}) {
            String json = body(a, "h@example.test", new byte[64]).replace(b64(a.publicKey()), b64(bad));
            assertEquals(400, api.status(api.post("/v2/auth/register", null, json)));
        }
    }

    // ------------------------------------------------------------------ the old rules

    @Test
    void usernameEmailAndCostRulesAreUnchanged() {
        assertEquals(200, api.status(register(attempt("first"), "same@example.test")));
        assertEquals(409, api.status(register(attempt("first"), "other@example.test")), "name taken");
        assertEquals("{\"ok\":false,\"error\":\"email_taken\"}", api.text(register(attempt("second"), "same@example.test")));
        assertEquals(409, api.status(register(attempt("admin"), "adm@example.test")), "a reserved name");
        Attempt noEmail = attempt("noemail");
        assertEquals(400, api.status(api.post("/v2/auth/register", null,
                body(noEmail, "", sign(noEmail, noEmail.challenge(), noEmail.publicKey(), "", noEmail.salt(), KDF)))));
        Attempt weak = attempt("weakkdf");
        String weakBody = body(weak, "w@example.test", new byte[64]).replace("\"iterations\":1,", "\"iterations\":99,");
        assertEquals(400, api.status(api.post("/v2/auth/register", null, weakBody)), "the cost must be the server's own");
        assertEquals(400, api.status(api.post("/v2/auth/register/begin", null, "{\"username\":\"a\"}")), "an invalid name");
        assertEquals(400, api.status(api.post("/v2/auth/register/begin", null, "{\"username\":\"fine\",\"x\":1}")), "an unknown field");
        assertEquals(400, api.status(api.post("/v2/auth/register/begin", null, "{\"username\":\"fine\",\"username\":\"again\"}")), "a repeated key");
    }

    @Test
    void beginAnswersTheSameForANameThatIsTakenAndOneThatIsNot() {
        api.account("taken", "user");
        JsonNode taken = api.body(api.post("/v2/auth/register/begin", null, "{\"username\":\"taken\"}"));
        JsonNode free = api.body(api.post("/v2/auth/register/begin", null, "{\"username\":\"freename\"}"));
        assertEquals(taken.properties().stream().map(java.util.Map.Entry::getKey).toList(), free.properties().stream().map(java.util.Map.Entry::getKey).toList());
        assertEquals(43, taken.path("challenge").asString().length());
        assertNotEquals(taken.path("challenge").asString(), free.path("challenge").asString());
    }

    // ------------------------------------------------------------------ an administrator creates an account

    @Test
    void anAdministratorCreatesAV2AccountThatMustChangeItsPassword() {
        Attempt a = attempt("created");
        String json = "{\"role\":\"USER\",\"status\":\"ACTIVE\",\"username\":\"created\",\"displayName\":\"Created\",\"salt\":\"" + b64(a.salt())
                + "\",\"iterations\":" + KDF.iterations() + ",\"memoryKiB\":" + KDF.memoryKib() + ",\"parallelism\":" + KDF.parallelism()
                + ",\"version\":" + KDF.version() + ",\"publicKey\":\"" + b64(a.publicKey()) + "\",\"challenge\":\"" + a.begin().path("challenge").asString()
                + "\",\"signature\":\"" + b64(sign(a, a.challenge(), a.publicKey(), "", a.salt(), KDF)) + "\"}";

        MvcResult r = api.post("/v2/users", root, json);

        assertEquals(200, api.status(r), api.text(r));
        assertEquals("USER", api.body(r).path("user").path("role").asString());
        assertEquals("V2", q("SELECT auth_scheme FROM users WHERE username = 'created'"));
        assertEquals("1", q("SELECT COUNT(*) FROM users WHERE username = 'created' AND auth_hash IS NULL AND must_change_password = 1"));
        MvcResult in = new V2Flow(api).signIn(new V2Flow.V2User("created", a.key(), a.publicKey()));
        assertEquals(200, api.status(in));
        assertTrue(api.body(in).path("user").path("mustChangePassword").asBoolean());
    }

    @Test
    void creatingNeedsTheRightsAndAValidProofAndAnAdminOnlyByAnAdmin() {
        api.account("bob", "user");
        String bob = api.token("bob");
        Attempt a = attempt("nope");
        String json = "{\"role\":\"USER\",\"username\":\"nope\",\"salt\":\"" + b64(a.salt()) + "\",\"iterations\":" + KDF.iterations()
                + ",\"memoryKiB\":" + KDF.memoryKib() + ",\"parallelism\":" + KDF.parallelism() + ",\"version\":" + KDF.version()
                + ",\"publicKey\":\"" + b64(a.publicKey()) + "\",\"challenge\":\"" + a.begin().path("challenge").asString()
                + "\",\"signature\":\"" + b64(sign(a, a.challenge(), a.publicKey(), "", a.salt(), KDF)) + "\"}";
        assertEquals(401, api.status(api.post("/v2/users", null, json)));
        assertEquals(403, api.status(api.post("/v2/users", bob, json)), "an ordinary account may not create accounts");
        assertEquals(400, api.status(api.post("/v2/users", root, json.replace("USER", "SUPERADMIN"))));
        assertEquals(401, api.status(api.post("/v2/users", root, json.replace(b64(sign(a, a.challenge(), a.publicKey(), "", a.salt(), KDF)), b64(new byte[64])))),
                "a signature that does not verify");
        assertEquals("0", q("SELECT COUNT(*) FROM users WHERE username = 'nope'"));
        assertEquals(401, api.status(api.post("/v2/users", root, json)), "the challenge was used up by the refused proof");
        Attempt fresh = attempt("nope");
        String right = json.replace(a.begin().path("challenge").asString(), fresh.begin().path("challenge").asString())
                .replace(b64(sign(a, a.challenge(), a.publicKey(), "", a.salt(), KDF)),
                        b64(a.key().sign(new LoginTranscript(Purpose.REGISTER, 1, "sig", SERVER_ID, "nope", fresh.challenge(), a.publicKey(), "", a.salt(), KDF).encode())));
        assertEquals(200, api.status(api.post("/v2/users", root, right)), "a fresh challenge and the right proof work");
    }
}
