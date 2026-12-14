package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.config.LoginV2Settings;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LoginV2SettingsTest {

    private static LoginV2Settings with(String serverId, boolean enabled, Duration lifetime) {
        return with(serverId, "https://api.example.test", enabled, lifetime);
    }

    private static LoginV2Settings with(String serverId, String origin, boolean enabled, Duration lifetime) {
        return new LoginV2Settings(serverId, origin, new LoginV2Settings.LoginV2(enabled, lifetime, Duration.ofDays(14)),
                new LoginV2Settings.V1Login(true), new LoginV2Settings.SessionBinding(true, true));
    }

    @Test
    void theV2LoginIsActiveOnlyWithAServerIdAndTheSwitchOn() {
        assertTrue(with("api.example.test", true, Duration.ofSeconds(60)).active());
        assertFalse(with(null, true, Duration.ofSeconds(60)).active());
        assertFalse(with("api.example.test", false, Duration.ofSeconds(60)).active());
    }

    @Test
    void aBlankServerIdCountsAsNoServerIdAndIsTrimmed() {
        assertNull(with("   ", true, Duration.ofSeconds(60)).serverId());
        assertNull(with("", true, Duration.ofSeconds(60)).serverId());
        assertEquals("api.example.test", with("  api.example.test ", true, Duration.ofSeconds(60)).serverId());
    }

    @Test
    void aServerIdTheTranscriptCannotCarryIsRefusedAtStartUp() {
        assertThrows(IllegalArgumentException.class, () -> with("x".repeat(256), true, Duration.ofSeconds(60)));
        assertThrows(IllegalArgumentException.class, () -> with("api\nexample", true, Duration.ofSeconds(60)));
        assertEquals(255, with("x".repeat(255), true, Duration.ofSeconds(60)).serverId().length());
    }

    @Test
    void theChallengeLifetimeStaysBetweenFiveSecondsAndFiveMinutes() {
        assertThrows(IllegalArgumentException.class, () -> with("a.test", true, Duration.ofSeconds(4)));
        assertThrows(IllegalArgumentException.class, () -> with("a.test", true, Duration.ofMinutes(6)));
        assertEquals(Duration.ofSeconds(5), with("a.test", true, Duration.ofSeconds(5)).loginV2().challengeLifetime());
        assertEquals(Duration.ofMinutes(5), with("a.test", true, Duration.ofMinutes(5)).loginV2().challengeLifetime());
    }

    @Test
    void theV1HashRetentionCannotBeNegativeAndTheV1LoginIsOnByDefault() {
        assertThrows(IllegalArgumentException.class, () -> new LoginV2Settings.LoginV2(true, Duration.ofSeconds(60), Duration.ofDays(-1)));
        assertEquals(Duration.ZERO, new LoginV2Settings.LoginV2(true, Duration.ofSeconds(60), Duration.ZERO).v1HashRetention());
        assertTrue(new LoginV2Settings.V1Login(true).enabled());
    }

    @Test
    void theV2LoginAlsoNeedsAPublicOrigin() {
        assertFalse(with("api.example.test", null, true, Duration.ofSeconds(60)).active());
        assertFalse(with("api.example.test", "  ", true, Duration.ofSeconds(60)).active());
        assertFalse(with("api.example.test", null, true, Duration.ofSeconds(60)).bindingActive());
        assertTrue(with("api.example.test", "https://api.example.test", true, Duration.ofSeconds(60)).bindingActive());
    }

    @Test
    void thePublicOriginIsReducedToSchemeHostAndPort() {
        assertEquals("https://api.example.test", with("a", " HTTPS://API.Example.test ", true, Duration.ofSeconds(60)).publicOrigin());
        assertEquals("https://api.example.test", with("a", "https://api.example.test:443", true, Duration.ofSeconds(60)).publicOrigin());
        assertEquals("https://api.example.test:8443", with("a", "https://api.example.test:8443", true, Duration.ofSeconds(60)).publicOrigin());
        assertEquals("http://localhost:8080", with("a", "http://localhost:8080", true, Duration.ofSeconds(60)).publicOrigin());
    }

    @Test
    void anythingButAPlainOriginIsRefusedAtStartUp() {
        for (String bad : new String[]{"api.example.test", "https://", "https://api.example.test/", "https://api.example.test/v1",
                "https://api.example.test?x=1", "https://api.example.test#f", "https://user@api.example.test", "ftp://api.example.test",
                "http://api.example.test", "https://api example.test"}) {
            assertThrows(IllegalArgumentException.class, () -> with("a", bad, true, Duration.ofSeconds(60)), bad);
        }
    }

    @Test
    void sessionBindingDefaultsKeepOldClientsWorkingAndUnboundCannotBeForbiddenWithoutAnOrigin() {
        LoginV2Settings.SessionBinding defaults = new LoginV2Settings.SessionBinding(true, true);
        assertTrue(defaults.allowUnbound());
        assertTrue(defaults.allowUnboundSensitive());
        assertThrows(IllegalArgumentException.class, () -> new LoginV2Settings("a", null, new LoginV2Settings.LoginV2(true,
                Duration.ofSeconds(60), Duration.ofDays(14)), new LoginV2Settings.V1Login(true),
                new LoginV2Settings.SessionBinding(false, true)));
    }
}
