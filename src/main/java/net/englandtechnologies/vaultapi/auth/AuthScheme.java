package net.englandtechnologies.vaultapi.auth;

/**
 * How an account proves who it is (docs/LOGIN_V2_PLAN.md). The state only moves forward, V1 to V2_PENDING to V2.
 */
public enum AuthScheme {
    /** The v1 login: the client sends authKey, the server checks it against auth_hash. */
    V1,
    /** A v2 public key is registered. v1 still works until the first successful v2 login. */
    V2_PENDING,
    /** The first v2 login happened. v1 is refused for this account. */
    V2
}
