package net.englandtechnologies.vaultapi.auth;

/**
 * Small helpers for the client address stored with sessions and audit rows.
 */
public final class ClientAddress {

    private ClientAddress() {
    }

    /**
     * @return the address text trimmed to the column width (45 characters), never null
     */
    public static String forStorage(String remoteAddress) {
        if (remoteAddress == null) {
            return "unknown";
        }
        return remoteAddress.length() <= 45 ? remoteAddress : remoteAddress.substring(0, 45);
    }
}
