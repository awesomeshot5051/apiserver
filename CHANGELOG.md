# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow semantic versioning.

## [3.2.0] - 2026-12-16

Works with ETVaultGuard 12.1 or later for everything new; older clients keep working with the old login. Run `migrate` (schema version 12)
before starting it. **Read [docs/DEPLOY.md](docs/DEPLOY.md) section 9 first.**

**If you built a 3.2.0 jar earlier, build it again.** The version number did not change, but an earlier build does not report `loginScheme`
(see "Passkey-only accounts" below), so a client cannot offer a passkey-only account the move to the v2 login. Check a jar with
`unzip -p etvaultguard-api.jar 'BOOT-INF/classes/net/englandtechnologies/vaultapi/mfa/MfaDtos*SecurityStatusResponse.class' | grep -a -c loginScheme`;
it prints 1 or more for the right build. There is no new migration: schema version 12 is still the last.

### Passkey-only accounts
- `GET /v1/account/security` now says `loginScheme` (`V1`, `V2_PENDING` or `V2`), so a client that signed in with a passkey alone can
  choose the right kind of password proof and offer the upgrade.
- The first right v2 proof of the password (`reauth`) on a `V2_PENDING` account now makes it `V2`, like a first v2 sign-in. An account that
  signs in with a passkey alone can never make that sign-in, so it would otherwise stay `V2_PENDING` for good with its old hash kept.

### !IMPORTANT! What is and is not solved
- The old login sends a key that is the same every time, so it can be replayed. The **v2 login** replaces it with a signature over a fresh
  challenge. It does **not** make a vault account safe from offline password guessing by someone who has the database: the key slot is still
  a verifier. The install key a client keeps is in the system keyring when the client finds one, and otherwise in an unencrypted file; a program running as the user can read either. The replay memory and the proof-failure limiter are per process, so a
  restart allows replay for up to a minute. Nothing on the server can tell that a person approving a passkey-alone sign-in did not start it.

### Added
- **The v2 login** (`/v2/auth/begin`, `/v2/auth/login`), re-authentication proofs (`/v2/auth/reauth/begin`, `reauth` in the bodies that took
  `currentAuthKey`), the upgrade of an account (`/v2/auth/upgrade/begin`, `/v2/auth/upgrade`; states `V1`, `V2_PENDING`, `V2`), and the
  `reset-login-scheme` command. Settings under `vault.security`: `server-id`, `public-origin`, `login-v2.*`, `v1-login.enabled`,
  `session-binding.*`.
- **Session binding** (DPoP, RFC 9449, with a body digest, RFC 9530): a session made with an install-key proof needs a fresh proof from that
  key on every request. `403 binding_required`, `401 invalid_dpop_proof`, `401 use_dpop_nonce`. A cheap per-address limit on refused proofs
  (`vault.limits.proof-failures-per-ip-per-minute`, 30).
- **v2 registration** (`/v2/auth/register/begin`, `/v2/auth/register`) and `POST /v2/users`: an account is created with a public key and a proof
  of possession, as `V2` with no old hash. `create-user` and `create-superadmin` create v2 accounts when the server serves v2 (`--scheme`).
- **Passkey-alone sign-in asks the approver for a code** the starting app shows (`userCode`), shows the request's time, a coarse network and the
  account, and needs a confirmation before the app gets the session. Five wrong codes end the ceremony; wrong codes are limited per address
  (`vault.limits.passkey-code-failures-per-ip-per-minute`, 20).
- **Names in the body.** `POST /v1/admin/access/templates/get`, `.../update`, `.../delete` and `POST /v1/admin/access/permissions/delete`. The old routes
  with the name in the address still work, answer `Deprecation: true`, and answer 404 once the old login is off.

### Changed
- Key slots of type `RECOVERY` are now used by the client (a recovery key for the vault). Nothing changed on the server for this: the slots
  endpoint already accepted the type, and a password change already keeps every slot but the password slot.
- With `vault.security.v1-login.enabled=false`, `POST /v1/register` and `POST /v1/users` answer 404 as well.
- Migration V10 and V11 (already applied) are unchanged. **V12** adds the passkey approval columns, the `CONFIRM` ceremony state and the
  `REGISTER` purpose of `auth_exchanges`.

## [3.1.0] - 2026-12-12

Works with ETVaultGuard 12.0 or later on the client for the vault. Run `migrate` (schema version 9) before starting it. Older
clients keep working as long as the account has no vault.

### Added
- **Vault key slots** (`GET` and `PUT /v1/vault/slots`, table `vault_slots`). The vault is client side: files are encrypted on the
  person's computer and stay there, so this server stores no file contents, names or file keys. All it keeps per account is the
  vault key wrapped in one to eight key slots that only the client can open. Reading and replacing need `files.manage`, are refused
  to a switched-user session, and replacing needs the current password again (a stolen session cannot overwrite the slots).
  `expectedRevision` stops a second computer from silently replacing the first one's vault key (`409 vault_conflict`).
- **Password change carries the new slot.** `POST /v1/auth/change-password` takes `expectedRevision` and `vaultSlot`. For an
  account with a vault they are required (`400 vault_slot_required` otherwise, so an older client cannot change the password and
  leave the vault locked), and the new credentials and the new slot are stored in one transaction. Other slots, such as a later
  recovery slot, are kept. The response gains `revision` when a slot was replaced.
- **A warning at start-up** if `vault.kdf` is below 3 passes or 64 MiB. Current clients refuse anything lower, so accounts created with
  such settings could not be used with them (development servers and the integration tests use cheap settings on purpose). The
  client rules a server's answers must meet are in section 3.2 of `docs/API.md`.
- `vault.sync.enabled`, reserved for a later paid server-side sync. It is wired up (setting, `sync.available` in the slot answers,
  a log warning if it is switched on) but **not available**: `sync.available` is always false and there are no file endpoints.
  See section 11.5 of `docs/API.md`.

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
