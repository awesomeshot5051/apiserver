package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.auth.LoginTranscript.Purpose;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;

import java.util.Base64;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * What a v2 client does, for the integration tests: put an account on v2, ask for challenges, sign them, and build the request
 * bodies of the login, the re-authentication and the upgrade. The real client arrives in step I7 and is cross-checked against this.
 */
final class V2Flow {

    static final String INVALID = "{\"ok\":false,\"error\":\"invalid_credentials\"}";
    static final String SERVER_ID = "etvg.test";
    /** The cheap Argon2 setting every test account is created with (see {@link Api}). */
    static final KdfParams KDF = new KdfParams(1, 1, 8192, 1);
    static final HexFormat HEX = HexFormat.of();

    /** An account and the key a client would derive for it. */
    record V2User(String name, TestEd25519 key, byte[] publicKey) {
    }

    private final Api api;

    V2Flow(Api api) {
        this.api = api;
    }

    static byte[] b64(String text) {
        return Base64.getUrlDecoder().decode(text);
    }

    static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String one(String sql) {
        return TestDatabase.query(sql).getFirst();
    }

    // ------------------------------------------------------------------ accounts

    /** The key a client derives for an existing account, without changing the account. */
    V2User keyFor(String name) {
        byte[] salt = HEX.parseHex(one("SELECT HEX(kdf_salt) FROM users WHERE username = '" + name + "'"));
        TestEd25519 key = new TestEd25519(TestSignKey.seed(Api.PASSWORD.toCharArray(), salt, KDF));
        return new V2User(name, key, key.publicKey());
    }

    /** Puts an existing v1 account straight on V2_PENDING (the v1 hash stays), as the upgrade endpoint would. */
    V2User moveToV2(String name) {
        V2User user = keyFor(name);
        TestDatabase.execute("UPDATE users SET auth_scheme = 'V2_PENDING', sig_public_key = UNHEX('" + HEX.formatHex(user.publicKey())
                + "') WHERE username = '" + name + "'");
        return user;
    }

    /** As {@link #moveToV2} and then as if the first v2 login had happened {@code daysAgo} days ago. */
    V2User moveToV2Active(String name, int daysAgo) {
        V2User user = moveToV2(name);
        TestDatabase.execute("UPDATE users SET auth_scheme = 'V2', v2_upgraded_at = NOW(3) - INTERVAL " + daysAgo
                + " DAY WHERE username = '" + name + "'");
        return user;
    }

    V2User v2Account(String name) {
        api.account(name, "user");
        return moveToV2(name);
    }

    // ------------------------------------------------------------------ login

    JsonNode begin(String name) {
        MvcResult r = api.post("/v2/auth/begin", null, "{\"username\":\"" + name + "\",\"schemes\":[\"sig\"]}");
        assertEquals(200, api.status(r), api.text(r));
        return api.body(r);
    }

    static LoginTranscript transcript(Purpose purpose, JsonNode begin, byte[] publicKey, String thumbprint) {
        return new LoginTranscript(purpose, 1, "sig", begin.path("serverId").asString(), begin.path("username").asString(),
                b64(begin.path("challenge").asString()), publicKey, thumbprint, b64(begin.path("salt").asString()),
                new KdfParams(begin.path("kdfVersion").asInt(), begin.path("iterations").asInt(), begin.path("memoryKiB").asInt(),
                        begin.path("parallelism").asInt()));
    }

    MvcResult loginWith(String name, JsonNode begin, byte[] signature) {
        return api.post("/v2/auth/login", null, "{\"username\":\"" + name + "\",\"challenge\":\"" + begin.path("challenge").asString()
                + "\",\"signature\":\"" + b64(signature) + "\"}");
    }

    MvcResult signIn(V2User user) {
        JsonNode begin = begin(user.name());
        return loginWith(user.name(), begin, user.key().sign(transcript(Purpose.LOGIN, begin, user.publicKey(), "").encode()));
    }

    /** Signs in with v2 and returns the session token. */
    String token(V2User user) {
        MvcResult r = signIn(user);
        assertEquals(200, api.status(r), api.text(r));
        return api.body(r).path("token").asString();
    }

    // ------------------------------------------------------------------ re-authentication

    /** The challenge for proving the password again, fetched with a session. */
    JsonNode beginReauth(String token) {
        MvcResult r = api.post("/v2/auth/reauth/begin", token, null);
        assertEquals(200, api.status(r), api.text(r));
        return api.body(r);
    }

    /** A complete proof for the signed-in account: {@code {"challenge":"...","signature":"..."}}. */
    String proof(V2User user, String token) {
        JsonNode begin = beginReauth(token);
        return proofFor(user, begin);
    }

    static String proofFor(V2User user, JsonNode begin) {
        byte[] signature = user.key().sign(transcript(Purpose.REAUTH, begin, user.publicKey(), "").encode());
        return "{\"challenge\":\"" + begin.path("challenge").asString() + "\",\"signature\":\"" + b64(signature) + "\"}";
    }

    // ------------------------------------------------------------------ upgrade

    JsonNode beginUpgrade(String token) {
        MvcResult r = api.post("/v2/auth/upgrade/begin", token, null);
        assertEquals(200, api.status(r), api.text(r));
        return api.body(r);
    }

    /** A complete, valid upgrade body for an account that has just signed in with v1 (and has no authenticator app). */
    String upgradeBody(V2User user, String token) {
        JsonNode begin = beginUpgrade(token);
        return upgradeBody(user, begin, api.authKey(user.name(), Api.PASSWORD), "");
    }

    /** The same with every part chosen by the caller; {@code extra} is added inside the JSON object, for example the mfa object. */
    static String upgradeBody(V2User user, JsonNode begin, String currentAuthKey, String extra) {
        byte[] signature = user.key().sign(transcript(Purpose.REGISTER, begin, user.publicKey(), "").encode());
        return "{\"currentAuthKey\":\"" + currentAuthKey + "\",\"publicKey\":\"" + b64(user.publicKey()) + "\",\"challenge\":\""
                + begin.path("challenge").asString() + "\",\"signature\":\"" + b64(signature) + "\"" + extra + "}";
    }
}
