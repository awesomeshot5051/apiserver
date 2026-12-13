package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.LoginTranscript.Purpose;
import net.englandtechnologies.vaultapi.auth.V2Flow.V2User;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * What an outsider can see must not say which kind of account a name is. A name on v1, on V2_PENDING, on V2 and a name that does
 * not exist get the same answer to {@code /v2/auth/begin} (status, the set of fields, the type and length of each, the chosen
 * scheme and every constant) and the same {@code 401} to a login that fails, down to the headers.
 */
@Testcontainers(disabledWithoutDocker = true)
class LoginV2IndistinguishableIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    V2Flow flow;
    V2User pending;
    V2User active;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        flow = new V2Flow(api);
        api.account("onv1", "user");
        api.account("pendinguser", "user");
        pending = flow.moveToV2("pendinguser");
        api.account("activeuser", "user");
        active = flow.moveToV2Active("activeuser", 1);
    }

    private static final String[] NAMES = {"onv1", "pendinguser", "activeuser", "nobodyhere"};

    /** The shape of a JSON value: its field names, the JSON type and the text length of each field. */
    private static Map<String, String> shape(JsonNode node) {
        Map<String, String> shape = new LinkedHashMap<>();
        for (String name : new TreeSet<>(names(node))) {
            JsonNode value = node.path(name);
            // The username echoes the name that was asked for, so its length is the one thing that may differ.
            boolean withLength = value.isString() && !"username".equals(name);
            shape.put(name, value.getNodeType() + (withLength ? ":" + value.asString().length() : ""));
        }
        return shape;
    }

    private static List<String> names(JsonNode node) {
        List<String> names = new ArrayList<>();
        node.propertyNames().forEach(names::add);
        return names;
    }

    private static List<String> headerNames(MvcResult r) {
        return new ArrayList<>(new TreeSet<>(r.getResponse().getHeaderNames()));
    }

    @Test
    void beginLooksTheSameForAV1AccountAV2AccountAndAnUnknownName() {
        List<MvcResult> results = new ArrayList<>();
        for (String name : NAMES) {
            // The client offers a newer scheme too: every account gets the same pick.
            results.add(api.post("/v2/auth/begin", null, "{\"username\":\"" + name + "\",\"schemes\":[\"opaque\",\"sig\"]}"));
        }
        MvcResult first = results.getFirst();
        for (int i = 0; i < results.size(); i++) {
            MvcResult r = results.get(i);
            assertEquals(200, api.status(r), NAMES[i]);
            assertEquals(api.status(first), api.status(r));
            assertEquals(shape(api.body(first)), shape(api.body(r)), "the fields, their types and their lengths for " + NAMES[i]);
            assertEquals(headerNames(first), headerNames(r), "response headers for " + NAMES[i]);
            for (String constant : new String[]{"scheme", "version", "serverId", "expiresInSeconds", "kdf", "kdfVersion", "ok"}) {
                assertEquals(api.body(first).path(constant), api.body(r).path(constant), constant + " for " + NAMES[i]);
            }
            assertEquals("sig", api.body(r).path("scheme").asString());
        }
    }

    @Test
    void aFailedLoginIsTheSame401ForEveryKindOfName() {
        List<MvcResult> failures = new ArrayList<>();
        TestEd25519 wrong = new TestEd25519(new byte[32]);
        for (String name : NAMES) {
            JsonNode begin = flow.begin(name);
            // A well-formed signature that is wrong for all of them (for the v1 and unknown names there is no key to be right for).
            byte[] signature = wrong.sign(V2Flow.transcript(Purpose.LOGIN, begin, active.publicKey(), "").encode());
            failures.add(flow.loginWith(name, begin, signature));
        }
        MvcResult first = failures.getFirst();
        for (int i = 0; i < failures.size(); i++) {
            MvcResult r = failures.get(i);
            assertEquals(401, api.status(r), NAMES[i]);
            assertEquals(V2Flow.INVALID, api.text(r), NAMES[i]);
            assertEquals(api.text(first), api.text(r));
            assertEquals(headerNames(first), headerNames(r), "response headers for " + NAMES[i]);
            assertEquals(first.getResponse().getContentType(), r.getResponse().getContentType());
        }
    }

    @Test
    void aFailedLoginWithTheRightKeyForTheWrongSchemeLooksTheSameAsAWrongPassword() {
        // The v1 account's owner has a key, but the account has not registered it: indistinguishable from a wrong signature.
        V2User v1Owner = flow.keyFor("onv1");
        MvcResult noKey = flow.signIn(v1Owner);
        JsonNode begin = flow.begin("activeuser");
        MvcResult wrong = flow.loginWith("activeuser", begin,
                new TestEd25519(new byte[32]).sign(V2Flow.transcript(Purpose.LOGIN, begin, active.publicKey(), "").encode()));
        assertEquals(api.status(wrong), api.status(noKey));
        assertEquals(api.text(wrong), api.text(noKey));
        assertEquals(headerNames(wrong), headerNames(noKey));
    }

    @Test
    void aV1LoginForAnAccountThatMovedToV2LooksLikeAWrongPassword() {
        MvcResult moved = api.loginResult("activeuser", Api.PASSWORD);
        MvcResult wrong = api.post("/v1/auth/login", null, "{\"username\":\"bob\",\"authKey\":\"" + "A".repeat(43) + "\"}");
        MvcResult unknown = api.post("/v1/auth/login", null, "{\"username\":\"nobodyhere\",\"authKey\":\"" + "A".repeat(43) + "\"}");
        for (MvcResult r : List.of(moved, wrong, unknown)) {
            assertEquals(401, api.status(r));
            assertEquals(V2Flow.INVALID, api.text(r));
            assertEquals(headerNames(moved), headerNames(r));
        }
    }
}
