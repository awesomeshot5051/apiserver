package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.sessionBinding.SensitiveEndpoints;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Walks every endpoint the application maps and requires each one to be classified: either {@link SensitiveEndpoints} says it is
 * sensitive, or it is named below as one that an unbound session may use. A new endpoint therefore fails this test until someone
 * decides, on purpose, which it is. (An endpoint a person does not need a session for is in the second list as well, because
 * binding cannot apply to it.)
 */
@Testcontainers(disabledWithoutDocker = true)
class EndpointClassificationIT extends IntegrationTest {

    /** "METHOD path" of every mapped endpoint that is deliberately not sensitive. */
    private static final Set<String> HARMLESS = Set.of(
            // no session at all
            "GET /v1/health", "GET /v1/kdf/defaults", "GET /v1/registration/status", "POST /v1/users", "POST /v1/register",
            "POST /v1/auth/prelogin", "POST /v1/auth/login", "POST /v1/auth/mfa/verify", "POST /v1/auth/mfa/passkey/start",
            "POST /v1/auth/mfa/passkey/poll", "POST /v1/auth/passkey/start", "POST /v1/auth/passkey/poll",
            "POST /v2/auth/begin", "POST /v2/auth/login", "POST /v2/auth/register/begin", "POST /v2/auth/register", "POST /v2/users",
            "GET /v1/web/passkey/x", "GET /v1/web/passkey.js", "GET /v1/web/passkey/x/options", "POST /v1/web/passkey/x/finish",
            "GET /v1/web/passkey/x/details", "POST /v1/web/passkey/x/code", "POST /v1/web/passkey/x/confirm",
            // a session, but only to look at one's own things, to keep it alive or to end it
            "POST /v1/auth/keepalive", "POST /v1/auth/logout", "GET /v1/vault/slots", "GET /v1/account/security",
            "GET /v1/account/admins", "POST /v1/account/messages/take");

    @Autowired RequestMappingHandlerMapping mapping;

    @Test
    void everyEndpointIsEitherSensitiveOrNamedAsHarmless() {
        List<String> unclassified = new ArrayList<>();
        Set<String> seen = new TreeSet<>();
        for (RequestMappingInfo info : mapping.getHandlerMethods().keySet()) {
            if (info.getPathPatternsCondition() == null) {
                continue;
            }
            Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
            for (String pattern : info.getPathPatternsCondition().getPatternValues()) {
                if (!(pattern.startsWith("/v1/") || pattern.startsWith("/v2/"))) {
                    continue;
                }
                String path = pattern.replaceAll("\\{[^/}]+}", "x");
                for (RequestMethod method : methods) {
                    String key = method + " " + path;
                    seen.add(key);
                    if (!SensitiveEndpoints.isSensitive(method.name(), path) && !HARMLESS.contains(key)) {
                        unclassified.add(key);
                    }
                }
            }
        }
        assertTrue(seen.size() > 50, "the walk found the endpoints: " + seen.size());
        assertTrue(unclassified.isEmpty(), "classify these endpoints in SensitiveEndpoints or in this test: " + unclassified);
    }

    @Test
    void theHarmlessListHasNoStaleEntries() {
        Set<String> mapped = new TreeSet<>();
        for (RequestMappingInfo info : mapping.getHandlerMethods().keySet()) {
            if (info.getPathPatternsCondition() == null) {
                continue;
            }
            for (String pattern : info.getPathPatternsCondition().getPatternValues()) {
                for (RequestMethod method : info.getMethodsCondition().getMethods()) {
                    mapped.add(method + " " + pattern.replaceAll("\\{[^/}]+}", "x"));
                }
            }
        }
        List<String> stale = new ArrayList<>();
        for (String entry : HARMLESS) {
            if (!mapped.contains(entry)) {
                stale.add(entry);
            }
        }
        assertTrue(stale.isEmpty(), "named as harmless but not mapped (a typo, or an endpoint that was removed): " + stale);
    }
}
