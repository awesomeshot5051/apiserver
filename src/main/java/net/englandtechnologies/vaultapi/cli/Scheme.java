package net.englandtechnologies.vaultapi.cli;

import net.englandtechnologies.vaultapi.config.LoginV2Settings;

/**
 * Which login a command-line account is created for. The commands derive the keys on the server host (the password is typed at its
 * terminal), so they can store either kind: a public key (v2) or the hash of an auth key (the old login).
 */
final class Scheme {

    private Scheme() {
    }

    /**
     * @param requested the value of {@code --scheme}, or null for none
     * @return true for v2, false for the old login, null if the value is not understood. Without {@code --scheme}, v2 whenever the
     * server is set up to serve it ({@code server-id} and {@code public-origin} configured, v2 enabled), because an account on the
     * old login could not sign in once the old login is switched off. Otherwise the old login, so the account can sign in at all.
     */
    static Boolean choose(String requested, LoginV2Settings settings) {
        if (requested == null) {
            return settings.active();
        }
        return switch (requested.toLowerCase(java.util.Locale.ROOT)) {
            case "v2" -> true;
            case "v1" -> false;
            default -> null;
        };
    }
}
