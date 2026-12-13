package net.englandtechnologies.vaultapi.auth;

/**
 * Result recorded in login_attempts. Only the audit table sees the real reason. The client
 * always gets the same generic failure for everything except SUCCESS and RATE_LIMITED.
 */
public enum AttemptOutcome {
    SUCCESS,
    BAD_CREDENTIALS,
    UNKNOWN_USER,
    DISABLED,
    LOCKED,
    RATE_LIMITED,
    /** The password was right but the second factor was not. */
    MFA_FAILED,
    /** A v2 login whose challenge was unknown, used, expired, or meant for another purpose or name. */
    BAD_CHALLENGE,
    /** A v2 login for an account that has no v2 key yet (it still signs in with v1). Not a wrong password: no failure is counted. */
    SCHEME_MISMATCH
}
