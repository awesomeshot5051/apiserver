package net.englandtechnologies.vaultapi.accounts;

/**
 * The three kinds of account. The role is derived, never stored on its own:
 * SUPERADMIN means a row in {@code system_owner} (at most one, enforced by the database),
 * ADMIN means the account has the {@code admin} template, anything else is USER.
 */
public enum Role {
    USER, ADMIN, SUPERADMIN
}
