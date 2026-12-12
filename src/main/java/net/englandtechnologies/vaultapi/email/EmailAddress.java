package net.englandtechnologies.vaultapi.email;

import java.text.Normalizer;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Checks and normalizes an email address. Deliberately simple: one @, something on each side, a dot in
 * the domain, no spaces or control characters, at most 254 characters. Whether the mailbox exists is
 * proven by the verification code, not by a pattern.
 */
public final class EmailAddress {

    public static final int MAX_LENGTH = 254;
    private static final Pattern SHAPE = Pattern.compile(
            "^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$");

    private EmailAddress() {
    }

    /**
     * @return the address trimmed and lower-cased, or empty if it is not acceptable
     */
    public static Optional<String> normalize(String raw) {
        if (raw == null) {
            return Optional.empty();
        }
        String email = Normalizer.normalize(raw.trim(), Normalizer.Form.NFKC).toLowerCase(Locale.ROOT);
        if (email.isEmpty() || email.length() > MAX_LENGTH || email.startsWith(".") || email.contains("..")
                || !SHAPE.matcher(email).matches() || email.indexOf('.') < 0) {
            return Optional.empty();
        }
        String local = email.substring(0, email.indexOf('@'));
        String topLevel = email.substring(email.lastIndexOf('.') + 1);
        if (local.endsWith(".") || topLevel.length() < 2) {
            return Optional.empty();
        }
        return Optional.of(email);
    }
}
