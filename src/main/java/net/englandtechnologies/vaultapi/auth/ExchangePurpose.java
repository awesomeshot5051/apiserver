package net.englandtechnologies.vaultapi.auth;

/**
 * What a row of {@code auth_exchanges} was handed out for. A challenge made for one purpose is refused for another.
 */
public enum ExchangePurpose {
    /** Signing in with the v2 protocol. */
    LOGIN,
    /** Proving the password again from a signed-in session. */
    REAUTH,
    /** Registering a v2 key for an account that still signs in with v1. */
    UPGRADE,
    /** Creating an account that signs in with the v2 login from the start. */
    REGISTER
}
