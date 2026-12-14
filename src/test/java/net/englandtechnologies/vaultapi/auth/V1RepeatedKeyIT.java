package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A key that appears twice in a v1 request body is a {@code 400 bad_request}, wherever it appears (docs: see {@code JsonConfig}).
 * It used to be {@code 500 server_error} for the keys of a record and was silently resolved (last one wins) for every other key.
 * The tests send the same body with and without the repeat, so the 400 can only come from the repeat.
 */
@Testcontainers(disabledWithoutDocker = true)
class V1RepeatedKeyIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    String token;
    String key;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.account("bob", "user");
        token = api.token("bob");
        key = api.authKey("bob", Api.PASSWORD);
    }

    private void refusedWithRepeat(String path, String bearer, String body, String repeat) {
        MvcResult repeated = api.post(path, bearer, body.replaceFirst("\\{", "{" + repeat + ","));
        assertEquals(400, api.status(repeated), path + " " + api.text(repeated));
        assertEquals("{\"ok\":false,\"error\":\"bad_request\"}", api.text(repeated), path);
    }

    @Test
    void aRepeatedKeyOfARecordIsABadRequestNotAServerError() {
        String login = "{\"username\":\"bob\",\"authKey\":\"" + key + "\"}";
        assertEquals(200, api.status(api.post("/v1/auth/login", null, login)), "the same body without a repeat is fine");
        refusedWithRepeat("/v1/auth/login", null, login, "\"username\":\"someone\"");
        refusedWithRepeat("/v1/auth/login", null, login, "\"authKey\":\"" + "A".repeat(43) + "\"");
        assertEquals(200, api.status(api.post("/v1/auth/prelogin", null, "{\"username\":\"bob\"}")));
        refusedWithRepeat("/v1/auth/prelogin", null, "{\"username\":\"bob\"}", "\"username\":\"nobody\"");
    }

    @Test
    void aRepeatedKeyThatNothingReadsIsRefusedToo() {
        // Before, a repeated unknown field was ignored and a repeated known one that is not a constructor argument took the last value.
        assertEquals(200, api.status(api.post("/v1/auth/prelogin", null, "{\"extra\":0,\"username\":\"bob\"}")), "once is fine");
        refusedWithRepeat("/v1/auth/prelogin", null, "{\"extra\":0,\"username\":\"bob\"}", "\"extra\":1");
        refusedWithRepeat("/v1/auth/login", null, "{\"extra\":{\"a\":1},\"username\":\"bob\",\"authKey\":\"" + key + "\"}",
                "\"extra\":{\"a\":2}");
    }

    @Test
    void aRepeatedKeyInsideANestedObjectIsRefused() {
        // The v2 proof object nested in a v1-path request body is read by the same reader.
        String body = "{\"reauth\":{\"challenge\":\"" + "A".repeat(43) + "\",\"challenge\":\"" + "B".repeat(43) + "\",\"signature\":\""
                + "A".repeat(86) + "\"}}";
        MvcResult r = api.post("/v1/account/mfa/totp/begin", token, body);
        assertEquals(400, api.status(r), api.text(r));
        assertEquals("{\"ok\":false,\"error\":\"bad_request\"}", api.text(r));
    }

    @Test
    void theOtherBodiesOfTheV1ApiAreCoveredByTheSameReader() {
        refusedWithRepeat("/v1/auth/mfa/verify", null, "{\"mfaToken\":\"" + "A".repeat(43) + "\",\"method\":\"totp\",\"code\":\"123456\"}",
                "\"code\":\"654321\"");
        refusedWithRepeat("/v1/account/mfa/totp/confirm", token, "{\"code\":\"123456\"}", "\"code\":\"654321\"");
        refusedWithRepeat("/v1/auth/change-username", token, "{\"newUsername\":\"robert\"}", "\"newUsername\":\"rob\"");
        refusedWithRepeat("/v1/account/email/change", token, "{\"currentAuthKey\":\"" + key + "\",\"email\":\"b@example.com\"}",
                "\"email\":\"c@example.com\"");
        MvcResult register = api.post("/v1/register", null, api.registerJson("newbie", Api.PASSWORD).replaceFirst("\\{", "{\"username\":\"other\","));
        assertEquals(400, api.status(register), api.text(register));
    }

    @Test
    void anOrdinaryRequestIsUnaffected() {
        assertEquals(200, api.status(api.post("/v1/auth/keepalive", token, null)));
        assertEquals(200, api.status(api.get("/v1/account/security", token)));
    }
}
