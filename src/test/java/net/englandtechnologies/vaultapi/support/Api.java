package net.englandtechnologies.vaultapi.support;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ClientKeyDerivation;
import net.englandtechnologies.vaultapi.auth.KdfParams;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.UUID;

/**
 * Drives the API the way a client does: prelogin, derive the key from the password, login, then
 * call endpoints with the bearer token. The key derivation is the server's own implementation,
 * which the unit tests prove matches the client's.
 */
public final class Api {

    public static final String PASSWORD = "correct horse battery staple";
    private static final KdfParams TEST_KDF = new KdfParams(1, 1, 8192, 1);

    private static final java.util.concurrent.atomic.AtomicInteger NEXT = new java.util.concurrent.atomic.AtomicInteger(1);

    /**
     * An address nobody else in the test run has used. The rate limiter keeps its state for the life of
     * the application context, so tests that depend on limits use their own addresses.
     */
    public static String freshAddress() {
        int n = NEXT.getAndIncrement();
        return "10." + (n / 65536 % 250 + 1) + "." + (n / 256 % 256) + "." + (n % 256 + 1 > 254 ? 1 : n % 256 + 1);
    }

    private final MockMvc mvc;
    private final JsonMapper json = JsonMapper.builder().build();
    private final AccountRepository accounts;
    private final ServerHasher hasher;
    private String remoteAddress = "127.0.0.1";

    public Api(MockMvc mvc, AccountRepository accounts, ServerHasher hasher) {
        this.mvc = mvc;
        this.accounts = accounts;
        this.hasher = hasher;
    }

    /** What the next requests claim as their TCP peer address. */
    public Api from(String address) {
        this.remoteAddress = address;
        return this;
    }

    // ------------------------------------------------------------------ seeding (straight into the database)

    /** Creates the SuperAdmin directly, as the create-superadmin command would. */
    public String superAdmin(String username) {
        String id = UUID.randomUUID().toString();
        accounts.createSuperAdmin(newAccount(id, username, "ACTIVE", false), now());
        return id;
    }

    /** Creates an account directly. {@code template} is "user" or "admin". */
    public String account(String username, String template) {
        return account(username, template, "ACTIVE", false);
    }

    public String account(String username, String template, String status, boolean mustChange) {
        String id = UUID.randomUUID().toString();
        accounts.createAccount(newAccount(id, username, status, mustChange), template, null, now());
        return id;
    }

    private AccountRepository.NewAccount newAccount(String id, String username, String status, boolean mustChange) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        String key = ClientKeyDerivation.encode(ClientKeyDerivation.deriveAuthKey(PASSWORD.toCharArray(), salt, TEST_KDF));
        return new AccountRepository.NewAccount(id, username, username, salt, TEST_KDF, hasher.hash(key), status, mustChange);
    }

    private static LocalDateTime now() {
        return LocalDateTime.now(java.time.ZoneOffset.UTC);
    }

    // ------------------------------------------------------------------ requests

    public MvcResult get(String path, String token) {
        return send(MockMvcRequestBuilders.get(path), token, null);
    }

    /** A GET the way a browser sends it: it accepts a page, not JSON. */
    public MvcResult getPage(String path, String accept) {
        try {
            return mvc.perform(MockMvcRequestBuilders.get(path).accept(accept)
                    .with((MockHttpServletRequest r) -> {
                        r.setRemoteAddr(remoteAddress);
                        return r;
                    })).andReturn();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public MvcResult post(String path, String token, String body) {
        return send(MockMvcRequestBuilders.post(path), token, body);
    }

    public MvcResult put(String path, String token, String body) {
        return send(MockMvcRequestBuilders.put(path), token, body);
    }

    public MvcResult patch(String path, String token, String body) {
        return send(MockMvcRequestBuilders.patch(path), token, body);
    }

    public MvcResult delete(String path, String token) {
        return send(MockMvcRequestBuilders.delete(path), token, null);
    }

    /**
     * Sends any request with exactly the headers given (so a test can send a DPoP proof, a digest or a scheme of its choosing).
     * A body, if there is one, is sent as JSON.
     */
    public MvcResult exchange(String method, String path, java.util.Map<String, String> headers, String body) {
        MockHttpServletRequestBuilder builder = MockMvcRequestBuilders.request(org.springframework.http.HttpMethod.valueOf(method), path)
                .accept(MediaType.APPLICATION_JSON).with((MockHttpServletRequest r) -> {
                    r.setRemoteAddr(remoteAddress);
                    return r;
                });
        headers.forEach(builder::header);
        if (body != null) {
            builder.contentType(MediaType.APPLICATION_JSON).content(body);
        }
        try {
            return mvc.perform(builder).andReturn();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Sends a request with a custom header (for example CF-Connecting-IP). */
    public MvcResult postWithHeader(String path, String body, String header, String value) {
        return send(MockMvcRequestBuilders.post(path).header(header, value), null, body);
    }

    private MvcResult send(MockHttpServletRequestBuilder builder, String token, String body) {
        builder.accept(MediaType.APPLICATION_JSON).with((MockHttpServletRequest r) -> {
            r.setRemoteAddr(remoteAddress);
            return r;
        });
        if (token != null) {
            builder.header(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        }
        if (body != null) {
            builder.contentType(MediaType.APPLICATION_JSON).content(body);
        }
        try {
            return mvc.perform(builder).andReturn();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ helpers

    /** Parses JSON text (for a test that reads a value from the database). */
    public JsonNode json(String text) {
        return json.readTree(text);
    }

    public JsonNode body(MvcResult result) {
        try {
            String text = result.getResponse().getContentAsString();
            return text.isEmpty() ? json.createObjectNode() : json.readTree(text);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public String text(MvcResult result) {
        try {
            return result.getResponse().getContentAsString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public int status(MvcResult result) {
        return result.getResponse().getStatus();
    }

    /** Derives the auth key for a user from the prelogin answer, like a client. */
    public String authKey(String username, String password) {
        JsonNode pre = body(post("/v1/auth/prelogin", null, "{\"username\":\"" + username + "\"}"));
        byte[] salt = Base64.getUrlDecoder().decode(pre.path("salt").asString());
        KdfParams params = new KdfParams(pre.path("version").asInt(), pre.path("iterations").asInt(),
                pre.path("memoryKiB").asInt(), pre.path("parallelism").asInt());
        return ClientKeyDerivation.encode(ClientKeyDerivation.deriveAuthKey(password.toCharArray(), salt, params));
    }

    public MvcResult loginResult(String username, String password) {
        return post("/v1/auth/login", null, "{\"username\":\"" + username + "\",\"authKey\":\"" + authKey(username, password) + "\"}");
    }

    /** Logs in with the standard test password and returns the whole response body. */
    public JsonNode login(String username) {
        MvcResult r = loginResult(username, PASSWORD);
        if (status(r) != 200) {
            throw new AssertionError("login of " + username + " failed with " + status(r) + ": " + text(r));
        }
        return body(r);
    }

    /** Logs in and returns just the token. */
    public String token(String username) {
        return login(username).path("token").asString();
    }

    /** A request body with the given account fields, as a client would send them for a new account. */
    public String newAccountJson(String extraFields, String username, String password) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        String key = ClientKeyDerivation.encode(ClientKeyDerivation.deriveAuthKey(password.toCharArray(), salt, TEST_KDF));
        return "{" + extraFields + "\"username\":\"" + username + "\",\"displayName\":\"" + username + "\",\"salt\":\""
                + Base64.getUrlEncoder().withoutPadding().encodeToString(salt) + "\",\"iterations\":1,\"memoryKiB\":8192,"
                + "\"parallelism\":1,\"version\":1,\"authKey\":\"" + key + "\"}";
    }

    /** A self-registration body: the account fields plus an email address derived from the username. */
    public String registerJson(String username, String password) {
        return newAccountJson("\"email\":\"" + username.toLowerCase() + "@example.com\",", username, password);
    }

    /** Same, with a chosen email address. */
    public String registerJson(String username, String password, String email) {
        return newAccountJson("\"email\":\"" + email + "\",", username, password);
    }
}
