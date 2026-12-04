package net.englandtechnologies.vaultapi.auth;

import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UsernameNormalizerTest {

    @Test
    void lowerCasesAndTrims() {
        assertEquals(Optional.of("alice"), UsernameNormalizer.normalize("  ALICE "));
    }

    @Test
    void acceptsTheAllowedPunctuation() {
        assertEquals(Optional.of("a.b_c-d@e+f"), UsernameNormalizer.normalize("a.b_c-d@e+f"));
    }

    @Test
    void foldsCompatibilityCharacters() {
        // The full-width letters normalize to ASCII, so they cannot be used to imitate another account.
        assertEquals(Optional.of("alice"), UsernameNormalizer.normalize("ａｌｉｃｅ"));
    }

    @Test
    void rejectsBadLengths() {
        assertTrue(UsernameNormalizer.normalize("ab").isEmpty());
        assertTrue(UsernameNormalizer.normalize("a".repeat(65)).isEmpty());
        assertEquals(Optional.of("a".repeat(64)), UsernameNormalizer.normalize("a".repeat(64)));
    }

    @Test
    void rejectsCharactersThatCouldBreakLogsOrSql() {
        for (String bad : new String[]{"a b c", "bo\nb", "bob;drop", "bob'--", "bob<script>", "bob/../x", "bob%00", "bo\u0000b"}) {
            assertTrue(UsernameNormalizer.normalize(bad).isEmpty(), bad);
        }
    }

    @Test
    void surroundingWhitespaceIsTrimmedButNeverKeptInside() {
        assertEquals(Optional.of("bob"), UsernameNormalizer.normalize("bob\n"));
        assertTrue(UsernameNormalizer.normalize("bo\tb").isEmpty());
    }

    @Test
    void nullIsRejected() {
        assertTrue(UsernameNormalizer.normalize(null).isEmpty());
    }
}
