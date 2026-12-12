package net.englandtechnologies.vaultapi.email;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EmailAddressTest {

    @Test
    void trimsAndLowerCases() {
        assertEquals("alice@example.com", EmailAddress.normalize("  Alice@Example.COM ").orElseThrow());
        assertEquals("a.b+tag@mail.example.co.uk", EmailAddress.normalize("A.B+tag@Mail.Example.co.uk").orElseThrow());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "alice", "alice@", "@example.com", "alice@example", "alice@@example.com",
            "alice@exam ple.com", "ali ce@example.com", "alice@example..com", "alice..b@example.com", ".alice@example.com",
            "alice.@example.com", "alice@-example.com", "alice@example-.com", "ali\nce@example.com", "a\u0000@example.com",
            "alice@example.c", "<script>@example.com", "alice@example.com, bob@example.com"})
    void refusesWhatCannotBeAnAddress(String raw) {
        assertTrue(EmailAddress.normalize(raw).isEmpty(), raw);
    }

    @Test
    void refusesNullAndOverlongAddresses() {
        assertTrue(EmailAddress.normalize(null).isEmpty());
        assertTrue(EmailAddress.normalize("a".repeat(65) + "@example.com").isEmpty(), "local part over 64");
        assertTrue(EmailAddress.normalize("a@" + "b".repeat(250) + ".com").isEmpty(), "over 254 in all");
    }
}
