package net.englandtechnologies.vaultapi.auth;

import java.text.Normalizer;
import java.util.Locale;
import java.util.Optional;

/**
 * Turns whatever the user typed into the single canonical form that is stored and looked up.
 *
 * <p>The database collation (utf8mb4_unicode_ci) already ignores case and accents, which blocks
 * lookalike accounts such as {@code Resume} and {@code Résumé}. It does not treat Unicode
 * compatibility forms consistently (for example full-width letters), so the application
 * normalizes with NFKC first. Both layers are intentional.</p>
 *
 * <p>Allowed after normalization: letters, digits and {@code . _ - @ +}, 3 to 64 characters.
 * Because the result uses only this small set, it is always safe to write to a log line.</p>
 */
public final class UsernameNormalizer {

    public static final int MIN_LENGTH = 3;
    public static final int MAX_LENGTH = 64;

    private UsernameNormalizer() {
    }

    /**
     * @param raw the name as received
     * @return the canonical name, or empty if the input is not an acceptable username
     */
    public static Optional<String> normalize(String raw) {
        if (raw == null) {
            return Optional.empty();
        }
        String s = Normalizer.normalize(raw, Normalizer.Form.NFKC).trim();
        // Lower-casing can produce characters that are not NFKC, so normalize again.
        s = Normalizer.normalize(s.toLowerCase(Locale.ROOT), Normalizer.Form.NFKC);

        if (s.length() < MIN_LENGTH || s.length() > MAX_LENGTH) {
            return Optional.empty();
        }
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            boolean ok = Character.isLetterOrDigit(cp) || cp == '.' || cp == '_' || cp == '-' || cp == '@' || cp == '+';
            if (!ok) {
                return Optional.empty();
            }
            i += Character.charCount(cp);
        }
        return Optional.of(s);
    }
}
