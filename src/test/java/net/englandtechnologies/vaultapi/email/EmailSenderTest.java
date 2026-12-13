package net.englandtechnologies.vaultapi.email;

import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EmailSenderTest {

    private static EmailSender sender(boolean enabled, String from, String keyFile, String endpoint) {
        return new EmailSender(new VaultProperties(null, null, null, null, null, null, null, null,
                new VaultProperties.Email(enabled, from, keyFile, endpoint), null, null));
    }

    @Test
    void isOffUnlessEnabledAndFullyConfigured() {
        assertFalse(sender(false, "a@b.example", "/k", "https://api.resend.com/emails").available());
        assertFalse(sender(true, null, "/k", "https://api.resend.com/emails").available());
        assertFalse(sender(true, " ", "/k", "https://api.resend.com/emails").available());
        assertFalse(sender(true, "a@b.example", null, "https://api.resend.com/emails").available());
        assertTrue(sender(true, "a@b.example", "/k", "https://api.resend.com/emails").available());
    }

    @Test
    void theKeyOnlyTravelsOverHttpsOrToTheLoopbackAddress() {
        assertFalse(sender(true, "a@b.example", "/k", "http://api.resend.com/emails").available());
        assertFalse(sender(true, "a@b.example", "/k", "http://192.0.2.10/emails").available());
        assertFalse(sender(true, "a@b.example", "/k", "ftp://127.0.0.1/emails").available());
        assertFalse(sender(true, "a@b.example", "/k", "not a url").available());
        assertTrue(sender(true, "a@b.example", "/k", "http://127.0.0.1:8080/emails").available());
    }

    @Test
    void sendingWithoutConfigurationOrWithAMissingKeyFileDoesNothingAndDoesNotThrow() {
        assertFalse(sender(false, null, null, "https://api.resend.com/emails").send("a@b.example", "s", "t").join());
        assertFalse(sender(true, "x@y.example", "/nonexistent/resend.key", "https://api.resend.com/emails")
                .send("a@b.example", "s", "t").join());
    }
}
