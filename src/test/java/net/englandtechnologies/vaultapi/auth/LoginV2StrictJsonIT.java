package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The v2 endpoints read their bodies strictly (a repeated key, an unknown field, trailing data and an empty body are all a 400),
 * while the v1 endpoints read theirs exactly as before. Strictness matters because two parsers that disagree about which of two
 * equal keys counts let an intermediary and the server see different requests.
 */
@Testcontainers(disabledWithoutDocker = true)
class LoginV2StrictJsonIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    V2Flow flow;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        flow = new V2Flow(api);
        api.account("bob", "user");
        flow.v2Account("alice");
    }

    private void assertBadRequest(String path, String token, String body) {
        MvcResult r = api.post(path, token, body);
        assertEquals(400, api.status(r), path + " accepted: " + body);
        assertEquals("{\"ok\":false,\"error\":\"bad_request\"}", api.text(r));
    }

    @Test
    void aRepeatedKeyIsRefusedOnEveryV2Endpoint() {
        assertBadRequest("/v2/auth/begin", null, "{\"username\":\"alice\",\"username\":\"bob\",\"schemes\":[\"sig\"]}");
        assertBadRequest("/v2/auth/begin", null, "{\"username\":\"alice\",\"schemes\":[\"sig\"],\"schemes\":[\"sig\"]}");
        String challenge = "A".repeat(43);
        String signature = "A".repeat(86);
        assertBadRequest("/v2/auth/login", null, "{\"username\":\"alice\",\"challenge\":\"" + challenge + "\",\"challenge\":\"" + challenge
                + "\",\"signature\":\"" + signature + "\"}");
        String token = api.token("bob");
        assertBadRequest("/v2/auth/upgrade", token, "{\"currentAuthKey\":\"" + challenge + "\",\"publicKey\":\"" + challenge
                + "\",\"publicKey\":\"" + challenge + "\",\"challenge\":\"" + challenge + "\",\"signature\":\"" + signature + "\"}");
        assertBadRequest("/v2/auth/upgrade", token, "{\"currentAuthKey\":\"" + challenge + "\",\"publicKey\":\"" + challenge
                + "\",\"challenge\":\"" + challenge + "\",\"signature\":\"" + signature + "\",\"mfa\":{\"method\":\"totp\",\"method\":\"recovery\",\"code\":\"1\"}}");
    }

    @Test
    void aRefusedDuplicateNeverReachesTheLoginLogicSoNothingIsCountedOrUsedUp() {
        JsonNode begin = flow.begin("alice");
        String challenge = begin.path("challenge").asString();
        assertBadRequest("/v2/auth/login", null, "{\"username\":\"alice\",\"username\":\"alice\",\"challenge\":\"" + challenge
                + "\",\"signature\":\"" + "A".repeat(86) + "\"}");
        assertEquals("0", V2Flow.one("SELECT failed_attempts FROM users WHERE username = 'alice'"));
        assertEquals("0", V2Flow.one("SELECT COUNT(*) FROM auth_exchanges WHERE consumed_at IS NOT NULL"), "the challenge is still unused");
        assertEquals("0", V2Flow.one("SELECT COUNT(*) FROM login_attempts"));
    }

    @Test
    void anUnknownFieldTrailingDataAndEmptyOrNonObjectBodiesAreRefused() {
        assertBadRequest("/v2/auth/begin", null, "{\"username\":\"alice\",\"schemes\":[\"sig\"],\"extra\":1}");
        assertBadRequest("/v2/auth/begin", null, "{\"username\":\"alice\",\"schemes\":[\"sig\"]} {}");
        assertBadRequest("/v2/auth/begin", null, "{\"username\":\"alice\",\"schemes\":[\"sig\"]}garbage");
        assertBadRequest("/v2/auth/begin", null, "");
        assertBadRequest("/v2/auth/begin", null, "   ");
        assertBadRequest("/v2/auth/begin", null, "null");
        assertBadRequest("/v2/auth/begin", null, "[]");
        assertBadRequest("/v2/auth/begin", null, "\"alice\"");
        assertBadRequest("/v2/auth/begin", null, "{\"username\":\"alice\",\"schemes\":[\"sig\"]");
        assertBadRequest("/v2/auth/login", null, "{\"username\":\"alice\",\"challenge\":\"" + "A".repeat(43) + "\",\"signature\":\"" + "A".repeat(86) + "\",\"x\":0}");
    }

    @Test
    void aBodyThatIsNotJsonByContentTypeIsRefused() throws Exception {
        MvcResult r = mvc.perform(MockMvcRequestBuilders.post("/v2/auth/begin").contentType(MediaType.TEXT_PLAIN)
                .content("{\"username\":\"alice\",\"schemes\":[\"sig\"]}").accept(MediaType.APPLICATION_JSON)).andReturn();
        assertEquals(415, r.getResponse().getStatus());
    }

    @Test
    void aWellFormedBodyStillWorks() {
        MvcResult r = api.post("/v2/auth/begin", null, "{\"username\":\"alice\",\"schemes\":[\"sig\"]}");
        assertEquals(200, api.status(r), api.text(r));
        assertEquals(200, api.status(flow.signIn(flow.keyFor("alice"))));
    }

    @Test
    void theV1EndpointsReadTheirBodiesExactlyAsBefore() {
        // v1 is not touched. An unknown field is still ignored there. A repeated key is already refused by the shared reader, but as
        // an unhandled 500 server_error rather than a 400: that is existing v1 behaviour, left as it is and reported separately.
        MvcResult unknownField = api.post("/v1/auth/prelogin", null, "{\"username\":\"bob\",\"extra\":true}");
        assertEquals(200, api.status(unknownField), api.text(unknownField));
        MvcResult duplicate = api.post("/v1/auth/prelogin", null, "{\"username\":\"nobody\",\"username\":\"bob\"}");
        assertTrue(api.status(duplicate) >= 400, "a repeated key must never be answered as if it were a normal request");
        assertEquals(500, api.status(duplicate), "characterization of the existing v1 behaviour, not a requirement");
    }
}
