package net.englandtechnologies.vaultapi;

import com.sun.net.httpserver.HttpServer;
import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Email addresses: required at self-registration, unique, and verified with a mailed code. The mail service
 * is replaced by a small local server that records what the API sends to it, in the shape Resend expects.
 */
@Testcontainers(disabledWithoutDocker = true)
class EmailIT extends IntegrationTest {

    private static final String FAKE_KEY = "re_test_not_a_real_key_123";
    private static final List<Sent> SENT = new CopyOnWriteArrayList<>();
    private static HttpServer mail;
    private static Path keyFile;

    private record Sent(String authorization, String contentType, JsonNode body) {
    }

    @DynamicPropertySource
    static void mailService(DynamicPropertyRegistry registry) throws IOException {
        keyFile = Files.createTempFile("resend-key", ".txt");
        Files.writeString(keyFile, FAKE_KEY + "\n");
        mail = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        mail.createContext("/emails", exchange -> {
            String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            SENT.add(new Sent(exchange.getRequestHeaders().getFirst("Authorization"),
                    exchange.getRequestHeaders().getFirst("Content-Type"), JsonMapper.builder().build().readTree(text)));
            byte[] reply = "{\"id\":\"1\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, reply.length);
            exchange.getResponseBody().write(reply);
            exchange.close();
        });
        mail.start();
        registry.add("vault.email.enabled", () -> "true");
        registry.add("vault.email.from", () -> "ETVaultGuard <noreply@example.com>");
        registry.add("vault.email.api-key-file", () -> keyFile.toString());
        registry.add("vault.email.endpoint", () -> "http://127.0.0.1:" + mail.getAddress().getPort() + "/emails");
    }

    @AfterAll
    static void stop() throws IOException {
        mail.stop(0);
        Files.deleteIfExists(keyFile);
    }

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    @Autowired net.englandtechnologies.vaultapi.mfa.MfaRepository mfaRepository;
    Api api;
    String root;

    @BeforeEach
    void setUp() {
        SENT.clear();
        api = new Api(mvc, accounts, hasher);
        api.superAdmin("root");
        api.account("carol", "admin");
        root = api.token("root");
        api.put("/v1/system/registration", root, "{\"mode\":\"OPEN\"}");
    }

    private MvcResult register(String username, String email) {
        return api.post("/v1/register", null, api.registerJson(username, "newcomer-password-1", email));
    }

    /** Waits for the asynchronous mail request to arrive. */
    private Sent lastMail() {
        long end = System.currentTimeMillis() + 5000;
        while (SENT.isEmpty() && System.currentTimeMillis() < end) {
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        assertFalse(SENT.isEmpty(), "a mail should have been sent");
        return SENT.getLast();
    }

    private static String codeIn(Sent mail) {
        Matcher m = Pattern.compile("\\b(\\d{6})\\b").matcher(mail.body().path("text").asString());
        assertTrue(m.find(), mail.body().toString());
        return m.group(1);
    }

    private String loginToken(String username) {
        return api.body(api.loginResult(username, "newcomer-password-1")).path("token").asString();
    }

    /** An account created by an admin (so it is active at once) that then adds an address from the Security screen. */
    private String tokenWithAddressPending(String username, String email) {
        api.account(username, "user");
        String token = api.token(username);
        SENT.clear();
        String key = api.authKey(username, Api.PASSWORD);
        assertEquals(200, api.status(api.post("/v1/account/email/change", token, "{\"currentAuthKey\":\"" + key + "\",\"email\":\"" + email + "\"}")));
        return token;
    }

    // ------------------------------------------------------------------ registering

    @Test
    void anEmailAddressIsRequiredToRegister() {
        assertEquals(400, api.status(api.post("/v1/register", null, api.newAccountJson("", "noemail", "newcomer-password-1"))));
        assertEquals(400, api.status(api.post("/v1/register", null, api.newAccountJson("\"email\":\"\",", "blank", "newcomer-password-1"))));
        assertEquals(400, api.status(register("bad", "not-an-address")));
        assertEquals(400, api.status(register("bad", "two@@example.com")));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM users WHERE username IN ('noemail','blank','bad')").getFirst());
    }

    @Test
    void theAddressIsStoredLowerCasedAndNotVerifiedUntilTheCodeIsEntered() {
        assertEquals(200, api.status(register("newcomer", "  New.Comer@Example.COM ")));
        assertEquals("new.comer@example.com", TestDatabase.query("SELECT email FROM users WHERE username='newcomer'").getFirst());
        assertEquals("1", TestDatabase.query("SELECT email_verified_at IS NULL FROM users WHERE username='newcomer'").getFirst());
    }

    @Test
    void oneAddressBelongsToOneAccountWhateverTheCase() {
        assertEquals(200, api.status(register("first", "shared@example.com")));
        MvcResult second = register("second", "Shared@Example.com");
        assertEquals(409, api.status(second));
        assertEquals("{\"ok\":false,\"error\":\"email_taken\"}", api.text(second));
        assertEquals("0", TestDatabase.query("SELECT COUNT(*) FROM users WHERE username='second'").getFirst(), "nothing half-created");
    }

    @Test
    void aTakenUsernameIsStillReportedAsATakenUsername() {
        assertEquals(200, api.status(register("first", "one@example.com")));
        MvcResult again = register("first", "other@example.com");
        assertEquals("{\"ok\":false,\"error\":\"username_taken\"}", api.text(again));
    }

    @Test
    void anAdminMayCreateAnAccountWithOrWithoutAnEmailAddress() {
        String carol = api.token("carol");
        assertEquals(200, api.status(api.post("/v1/users", carol, api.newAccountJson("\"role\":\"USER\",", "plain", "plain-password-123"))));
        assertEquals(200, api.status(api.post("/v1/users", carol, api.newAccountJson("\"role\":\"USER\",\"email\":\"with@example.com\",", "mailed", "plain-password-123"))));
        assertEquals("with@example.com", TestDatabase.query("SELECT email FROM users WHERE username='mailed'").getFirst());
        assertEquals(409, api.status(api.post("/v1/users", carol, api.newAccountJson("\"role\":\"USER\",\"email\":\"WITH@example.com\",", "dup", "plain-password-123"))));
        assertEquals(400, api.status(api.post("/v1/users", carol, api.newAccountJson("\"role\":\"USER\",\"email\":\"junk\",", "junk", "plain-password-123"))));
    }

    // ------------------------------------------------------------------ the address of a self-registered account

    @Test
    void registeringSendsASixDigitCodeThroughTheMailServiceWithTheKeyFromTheFile() {
        register("newcomer", "new@example.com");
        Sent sent = lastMail();
        assertEquals("Bearer " + FAKE_KEY, sent.authorization(), "the key file is read and trimmed");
        assertEquals("application/json", sent.contentType());
        assertEquals("ETVaultGuard <noreply@example.com>", sent.body().path("from").asString());
        assertEquals("new@example.com", sent.body().path("to").get(0).asString());
        assertTrue(sent.body().path("subject").asString().contains("verification code"));
        assertEquals(6, codeIn(sent).length());
        assertFalse(sent.body().toString().contains(FAKE_KEY), "the key is a header, never in the message");
    }

    @Test
    void theAccountSignsInAtOnceAndConfirmsTheAddressInsideTheProgram() {
        assertEquals("{\"ok\":true,\"status\":\"ACTIVE\"}", api.text(register("newcomer", "new@example.com")));
        String code = codeIn(lastMail());
        String token = loginToken("newcomer");
        assertFalse(api.body(api.get("/v1/account/security", token)).path("emailVerified").asBoolean());
        assertEquals(200, api.status(api.post("/v1/account/email/verify", token, "{\"code\":\"" + code + "\"}")));
        assertTrue(api.body(api.get("/v1/account/security", token)).path("emailVerified").asBoolean());
    }

    @Test
    void thereIsNoPublicWayToConfirmARegistration() {
        assertEquals(404, api.status(api.post("/v1/register/verify", null, "{\"username\":\"x\",\"code\":\"123456\"}")));
    }

    @Test
    void inApprovalModeTheAdministratorsAreToldAtOnce() {
        api.put("/v1/system/registration", root, "{\"mode\":\"APPROVAL\"}");
        assertEquals("{\"ok\":true,\"status\":\"PENDING\"}", api.text(register("wait1", "wait1@example.com")));
        assertEquals("wait1 has registered and is waiting for approval.",
                TestDatabase.query("SELECT body FROM messages WHERE body LIKE 'wait1%' LIMIT 1").getFirst());
    }

    @Test
    void theCodeIsStoredOnlyAsAKeyedHash() {
        register("newcomer", "new@example.com");
        String code = codeIn(lastMail());
        String stored = TestDatabase.query("SELECT HEX(code_hash) FROM email_codes").getFirst();
        assertEquals(64, stored.length());
        assertFalse(stored.contains(code));
    }

    // ------------------------------------------------------------------ the address of an existing account

    @Test
    void theMailedCodeVerifiesTheAddressOfAnExistingAccount() {
        String token = tokenWithAddressPending("dave", "dave@example.com");
        String code = codeIn(lastMail());
        JsonNode before = api.body(api.get("/v1/account/security", token));
        assertEquals("dave@example.com", before.path("email").asString());
        assertFalse(before.path("emailVerified").asBoolean());
        assertTrue(before.path("emailAvailable").asBoolean());

        assertEquals(200, api.status(api.post("/v1/account/email/verify", token, "{\"code\":\"" + code + "\"}")));
        assertTrue(api.body(api.get("/v1/account/security", token)).path("emailVerified").asBoolean());
        assertEquals(400, api.status(api.post("/v1/account/email/verify", token, "{\"code\":\"" + code + "\"}")), "a code works once");
    }

    @Test
    void malformedCodesAreABadRequest() {
        String token = tokenWithAddressPending("dave", "dave@example.com");
        for (String bad : new String[]{"", "12345", "1234567", "abcdef", "12 34 5x"}) {
            assertEquals(400, api.status(api.post("/v1/account/email/verify", token, "{\"code\":\"" + bad + "\"}")), bad);
        }
        assertEquals(400, api.status(api.post("/v1/account/email/verify", token, "{}")));
    }

    @Test
    void anotherAccountCannotUseMyCode() {
        tokenWithAddressPending("dave", "dave@example.com");
        String code = codeIn(lastMail());
        String other = tokenWithAddressPending("erin", "erin@example.com");
        assertEquals(400, api.status(api.post("/v1/account/email/verify", other, "{\"code\":\"" + code + "\"}")));
        assertFalse(api.body(api.get("/v1/account/security", other)).path("emailVerified").asBoolean());
    }

    @Test
    void aNewCodeCanBeRequestedFromTheSecurityScreenButNotMoreThanOncePerMinute() {
        String token = tokenWithAddressPending("dave", "dave@example.com");
        lastMail();
        MvcResult tooSoon = api.post("/v1/account/email/send-code", token, null);
        assertEquals(429, api.status(tooSoon));
        assertTrue(Integer.parseInt(tooSoon.getResponse().getHeader("Retry-After")) >= 1);

        TestDatabase.execute("UPDATE email_codes SET sent_at = NOW(3) - INTERVAL 2 MINUTE");
        SENT.clear();
        assertEquals(200, api.status(api.post("/v1/account/email/send-code", token, null)));
        String fresh = codeIn(lastMail());
        assertEquals(200, api.status(api.post("/v1/account/email/verify", token, "{\"code\":\"" + fresh + "\"}")));
        assertEquals(400, api.status(api.post("/v1/account/email/send-code", token, null)), "nothing to verify any more");
    }

    // ------------------------------------------------------------------ changing the address

    @Test
    void changingTheAddressNeedsThePasswordClearsVerificationAndMailsTheNewAddress() {
        String token = tokenWithAddressPending("dave", "dave@example.com");
        api.post("/v1/account/email/verify", token, "{\"code\":\"" + codeIn(lastMail()) + "\"}");
        SENT.clear();

        String wrongKey = "{\"currentAuthKey\":\"" + "A".repeat(43) + "\",\"email\":\"moved@example.com\"}";
        assertEquals(401, api.status(api.post("/v1/account/email/change", token, wrongKey)));

        String key = api.authKey("dave", Api.PASSWORD);
        assertEquals(400, api.status(api.post("/v1/account/email/change", token, "{\"currentAuthKey\":\"" + key + "\",\"email\":\"junk\"}")));
        assertEquals(200, api.status(api.post("/v1/account/email/change", token, "{\"currentAuthKey\":\"" + key + "\",\"email\":\"Moved@Example.com\"}")));
        JsonNode status = api.body(api.get("/v1/account/security", token));
        assertEquals("moved@example.com", status.path("email").asString());
        assertFalse(status.path("emailVerified").asBoolean());
        assertEquals("moved@example.com", lastMail().body().path("to").get(0).asString());
    }

    @Test
    void youCannotTakeAnAddressSomeoneElseHas() {
        register("newcomer", "new@example.com");
        api.account("dave", "user");
        String key = api.authKey("dave", Api.PASSWORD);
        assertEquals(409, api.status(api.post("/v1/account/email/change", api.token("dave"),
                "{\"currentAuthKey\":\"" + key + "\",\"email\":\"new@example.com\"}")));
    }
}
