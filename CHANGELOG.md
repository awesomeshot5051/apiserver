# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow semantic versioning.

## [3.0.0] - 2026-12-11

Needs ETVaultGuard 11.0 or later on the client for the new screens. Run `migrate` (schema version 8) before starting it.

### Added
- **Email addresses.** Self-registration now requires one (an administrator may add one when creating an account, and
  anyone can add or change theirs). Unique ignoring case (`409 email_taken`). A six digit code can be mailed to prove the
  address; verification is not required to sign in.
- **Mail through Resend** (free tier) with plain JDK HTTP, optional and off by default. The API key is read from a file named
  in `vault.email.api-key-file` and is never logged.
- **Two-step sign-in.** Authenticator apps (TOTP, RFC 6238, any app), one-time recovery codes, and passkeys (WebAuthn, through
  the Yubico library). A correct key on an account with a second factor returns an MFA token instead of a session; the
  client finishes with `/v1/auth/mfa/*`. Wrong second factors count toward the same lockout as wrong passwords. Changing a
  factor needs the password again.
- **Passkeys through the web browser**, because a desktop program cannot reach the platform's passkey store. The API serves
  the page; it needs `vault.webauthn.rp-id` and `vault.webauthn.origin`, and is off without them.
- `POST /v1/admin/users/{id}/mfa-reset` and the `reset-mfa --username=NAME` command for people who lost their factors.
- Tables `user_totp`, `recovery_codes`, `passkeys`, `mfa_challenges`, `webauthn_ceremonies` and `email_codes`.

- **Required two-step verification.** An administrator can require it of a user, and the SuperAdmin of admins or everyone
  (`mfa.required_for`). The server refuses everything but setting it up (`403 mfa_setup_required`) until the account has a
  factor, on every request. A required factor cannot be removed.
- **Passkey sign-in instead of the password** (passwordless), allowed by the SuperAdmin and chosen per account. No username is
  sent; user verification is required; the poll token stays in the app. Migration V8.
- A rejected passkey is now logged with its reason (wrong origin, bad signature, or passwordless not switched on for the account).
- The default sender is `ETVaultGuard <noreply@etvg.englandtechnologies.net>`.

### Changed
- `POST /v1/auth/login` can answer with `mfaRequired` instead of a session.
- `POST /v1/register` requires `email`.
- `.gitignore` excludes `.rsendapikey*` and `*apikey*`.

## [2.0.0] - 2026-12-04

**This release is a full refactoring. The previous server no longer exists, so old client versions will not work with
this server.** Clients must be ETVaultGuard 10.0 or later. There is no upgrade path for old data or old clients.

### Changed
- The license is now the PolyForm Noncommercial License 1.0.0 (source-available; no commercial use or selling access).

- Complete rewrite as a Spring Boot 4 service (Java 25) with its own typed REST API under `/v1`, replacing the previous
  server and the clients' direct database access.
- New authentication: the client derives a key from the password (Argon2id, HKDF-SHA256) and sends only that. The server
  stores an Argon2id hash of the key and never sees the password. Sessions use hashed opaque tokens in place of the earlier
  scheme.
- The database schema is managed by Flyway migrations. Only the `migrate` command, using a separate privileged account,
  changes the schema; the service account has data rights only.

### Added

- Sign-in with uniform failure responses, per-address and global rate limits, progressive account lockout, session idle and
  absolute lifetimes, and keepalive.
- Roles: one SuperAdmin (enforced by the database), administrators and standard users.
- Attribute-based access control with built-in and custom permission sets, custom permissions, and per-user overrides.
- Account administration: create, list, change role or status, delete, rename, change password, password policy with
  expiry, switch user (SuperAdmin), deletion requests and messages.
- Self-registration, off by default, with `APPROVAL` and `OPEN` modes.
- Mandatory HTTPS with certificate reload, security headers, a 16 KiB request limit, and trusted-proxy support for
  `CF-Connecting-IP`.
- Command line modes: `migrate`, `create-superadmin`, `create-user`.
- An automated test suite (unit and Docker-based integration tests).

### Removed

- The previous server, its endpoints, authentication and wake-on-LAN support. None of it is carried over.
