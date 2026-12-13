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
        return new LoginV2Settings(serverId, new LoginV2Settings.LoginV2(enabled, lifetime));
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
}
