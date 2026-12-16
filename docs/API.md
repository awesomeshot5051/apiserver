# API reference

Protocol version: **v1** (paths start with `/v1`) and the **v2 login** (paths start with `/v2`, section 12). Implemented by
ETVaultGuard API server 3.2.0 and used by ETVaultGuard 12.1. The server implementation is authoritative; where this document and the server disagree, the
document is wrong. The same text is kept in the ETVaultGuard client repository (`docs/API.md`).

## 1. Conventions

- Transport is HTTPS only. Clients must refuse an `http://` URL and must not follow a redirect to `http://`.
- Bodies are JSON in UTF-8 with `Content-Type: application/json`.
- Requests larger than 16 KiB are rejected with `413`. Chunked requests are rejected with `411`; clients send a normal
  `Content-Length`.
- Binary values (salts, keys, tokens) are base64url without padding.
- Every response, including errors, carries `Cache-Control: no-store`.
- Every error body is `{"ok":false,"error":"<code>"}` (section 7).
- Authenticated endpoints take `Authorization: Bearer <token>`.
- There is no generic query or procedure endpoint. Every operation is a typed endpoint listed below.
- Client address. Rate limits, audit rows and sessions use the address of the TCP peer. If the server is configured
  with trusted proxy addresses (for example a Cloudflare tunnel), the single `CF-Connecting-IP` header sent by one of
  those peers is used instead. Headers from any other peer are ignored, and `X-Forwarded-For` is never used.

## 2. Endpoint summary

| Method and path | Access | Purpose |
|---|---|---|
| `GET /v1/health` | public | Liveness and database reachability |
| `POST /v1/auth/prelogin` | public | Public Argon2 inputs for a username |
| `POST /v1/auth/login` | public | Exchange the derived key for a session |
| `POST /v1/auth/mfa/verify` | MFA token | Finish signing in with an authenticator code or a recovery code |
| `POST /v1/auth/mfa/passkey/start` | MFA token | Start the passkey step of signing in |
| `POST /v1/auth/mfa/passkey/poll` | MFA token | Ask whether the browser finished the passkey step |
| `POST /v1/auth/passkey/start` | public | Start signing in with a passkey alone (10.8) |
| `POST /v1/auth/passkey/poll` | poll token | Ask whether the browser finished |
| `POST /v2/auth/begin` | public | Start the v2 login: a challenge and the account's Argon2 inputs (12.3) |
| `POST /v2/auth/login` | public | Finish the v2 login with a signature (12.3) |
| `POST /v2/auth/reauth/begin` | session | A challenge for proving the password again (12.4) |
| `POST /v2/auth/upgrade/begin`, `POST /v2/auth/upgrade` | session | Move an account from the old login to v2 (12.5) |
| `POST /v2/auth/register/begin`, `POST /v2/auth/register` | public | Create an account that signs in with v2 from the start (12.6) |
| `POST /v2/users` | session, `users.create` | Create a user or an admin that signs in with v2 from the start (12.6) |
| `POST /v1/auth/keepalive` | session | Extend the session and refresh `allowedActions` |
| `POST /v1/auth/logout` | session | End the session |
| `POST /v1/auth/change-password` | session | Change the caller's password (and, with a vault, its key slot, 11.3) |
| `POST /v1/auth/change-username` | session | Rename the caller |
| `GET /v1/kdf/defaults` | public | Argon2 parameters for new accounts |
| `GET /v1/registration/status` | public | Registration mode and password policy |
| `POST /v1/register` | public | Create an account for oneself, if registration is open (old login; refused when it is switched off, 12.2) |
| `POST /v1/users` | session, `users.create` | Create a standard user or an admin (old login; refused when it is switched off, 12.2) |
| `GET /v1/admin/users` | session, `users.manage` | List users |
| `PATCH /v1/admin/users/{id}` | session | Change a user's role or status |
| `DELETE /v1/admin/users/{id}` | session, `users.delete` | Delete a user |
| `GET /v1/admin/access/templates` | session, `access.manage` | List permission sets |
| `POST /v1/admin/access/templates` | SuperAdmin | Create a custom permission set |
| `POST /v1/admin/access/templates/get` | session, `access.manage` | Read a set; the name is in the body (5.2) |
| `POST /v1/admin/access/templates/update` | session, `access.manage` (see 5.2) | Replace what a set grants; the name is in the body |
| `POST /v1/admin/access/templates/delete` | SuperAdmin | Delete a custom set; the name is in the body |
| `GET /v1/admin/access/templates/{name}` | session, `access.manage` | **Deprecated**: use `.../templates/get` |
| `PUT /v1/admin/access/templates/{name}` | session, `access.manage` (see 5.2) | **Deprecated**: use `.../templates/update` |
| `DELETE /v1/admin/access/templates/{name}` | SuperAdmin | **Deprecated**: use `.../templates/delete` |
| `GET /v1/admin/access/users/{id}` | session, `access.manage` | Read a user's effective permissions |
| `PUT /v1/admin/access/users/{id}` | session, `access.manage` | Set a user's permissions |
| `PUT /v1/admin/access/users/{id}/templates` | session, `access.manage` | Set a user's custom sets |
| `POST /v1/admin/access/permissions` | SuperAdmin | Create a custom permission |
| `POST /v1/admin/access/permissions/delete` | SuperAdmin | Delete a custom permission; the action is in the body |
| `DELETE /v1/admin/access/permissions/{action}` | SuperAdmin | **Deprecated**: use `.../permissions/delete` |
| `GET /v1/vault/slots` | session, `files.manage` | Read the caller's vault key slots (11.1, server 3.1.0) |
| `PUT /v1/vault/slots` | session, `files.manage` | Replace the caller's vault key slots (11.2, server 3.1.0) |
| `GET /v1/system/policy` | session | Read the password policy |
| `PUT /v1/system/policy` | SuperAdmin | Change the password policy |
| `PUT /v1/system/registration` | SuperAdmin | Set the registration mode |
| `POST /v1/admin/switch-user` | SuperAdmin | Start a session as another user |
| `POST /v1/admin/users/{id}/mfa-reset` | session, `users.manage` | Remove a user's second factors |
| `PUT /v1/admin/users/{id}/mfa-requirement` | session, `users.manage` | Require (or stop requiring) a second factor of a user |
| `GET /v1/system/mfa-policy`, `PUT /v1/system/mfa-policy` | SuperAdmin | Whose second factor is mandatory; whether passkey sign-in is allowed |
| `POST /v1/account/mfa/passwordless` | session + password | Sign in with a passkey instead of the password, or back |
| `GET /v1/account/security` | session | Email, authenticator app, passkeys and recovery codes of the caller |
| `POST /v1/account/mfa/totp/begin` | session + password | Create a secret for an authenticator app |
| `POST /v1/account/mfa/totp/confirm` | session | Turn the authenticator app on with a code from it |
| `POST /v1/account/mfa/totp/disable` | session + password | Turn the authenticator app off |
| `POST /v1/account/mfa/recovery-codes` | session + password | Replace the recovery codes |
| `POST /v1/account/mfa/passkeys/begin` | session + password | Start adding a passkey |
| `POST /v1/account/mfa/passkeys/poll` | session | Ask whether the browser finished adding it |
| `POST /v1/account/mfa/passkeys/{id}/delete` | session + password | Remove a passkey |
| `POST /v1/account/email/change` | session + password | Set or change the email address |
| `POST /v1/account/email/send-code` | session | Mail a new verification code |
| `POST /v1/account/email/verify` | session | Verify the address with the mailed code |
| `GET /v1/web/passkey/{ceremonyId}` and `.../details`, `.../options`, `POST .../code`, `.../finish`, `.../confirm`, `GET /v1/web/passkey.js` | ceremony id | The web page a passkey step happens on (sections 10.4 and 10.8) |
| `GET /v1/account/admins` | session | List admins a request can be sent to |
| `POST /v1/account/deletion-request` | session | Ask admins to delete the caller's account |
| `POST /v1/account/messages/take` | session | Return and mark read the caller's unread messages |

"session" means any signed-in user. A named permission such as `users.manage` is checked on the server against the
caller's effective permissions. "SuperAdmin" requires the SuperAdmin role in addition to the named permission
`system.configure` or `access.manage` where one applies.

## 3. Authentication

The password never leaves the client. The client derives a key from it, and only that key is sent. The server stores a
hash of the key and cannot recover the password.

### 3.1 Key derivation

Client and server implementations must produce identical keys.

1. `pw` is the UTF-8 encoding of the password after Unicode NFKC normalization.
2. `master` is Argon2id (version 0x13) over `pw` with the account's 16-byte salt and the `iterations`, `memoryKiB` and
   `parallelism` from prelogin, producing 32 bytes. No secret key and no associated data are used.
3. `authKey` is HKDF-SHA256 (RFC 5869) over `master` with an empty salt, the info string `etvg-auth-v1` (ASCII) and 32
   bytes of output. It is sent as base64url without padding (43 characters).
4. `encKey` is the same HKDF with the info string `etvg-enc-v1`. It never leaves the client. It protects the vault key
   slots (section 11).

The server stores `Argon2id(authKey text)` as a PHC string. Usernames are normalized by the server (NFKC, trimmed, lower
case, 3 to 64 letters, digits or `. _ - @ +`); clients may send what the user typed.

Test vectors. The salt is `000102030405060708090a0b0c0d0e0f` in all three.

| Password | iterations | memoryKiB | parallelism | authKey |
|---|---|---|---|---|
| `correct horse battery staple` | 3 | 65536 | 4 | `UcHyPr4TPJq2ar68HuK-TZW0Jv4eSZiLETOxsNCC36Y` |
| `correct horse battery staple` | 1 | 8192 | 1 | `VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8` |
| `Ünïcödé Pässwörd ①` | 1 | 8192 | 1 | `c7bi9Cpm21y_tbC54JQ-BPCxtxWfvFmguPGI28Zpmjo` |

The third password is typed precomposed; NFKC normalization is what makes the result match. The server and the client
test suites both check all three.

### 3.2 Prelogin

`POST /v1/auth/prelogin` with `{"username":"Alice"}` returns:

```json
{"kdf":"argon2id","salt":"0fp84q5Ih6NWXI7MDdj1KA","iterations":3,"memoryKiB":65536,"parallelism":4,"version":1}
```

A username that does not exist receives a deterministic fake answer of the same shape, so the endpoint does not reveal
which accounts exist. Clients must reject parameters outside these limits, which protects against a hostile server
requesting absurd work: `kdf` equal to `argon2id`, a 16-byte salt, `iterations` 1 to 20, `memoryKiB` 8192 to 524288,
`parallelism` 1 to 16.

Those limits only stop absurd work. They are not safe settings, and a client must not treat them as such. A server (hijacked, or
simply untrusted, which is the design) can answer prelogin with the weakest setting: the client then derives `authKey` cheaply and
sends it, and the server can guess the password offline at a fraction of the intended cost, without the login ever succeeding. The
same goes for the key that wraps a new vault key and for a new password. A client therefore must, **before deriving anything**:

1. **Refuse settings below its own floor.** The reference client refuses fewer than 3 iterations or less than 65536 KiB, the same as
   the server's default (`parallelism` is not part of the floor). A floor must be a setting of the client, not something the server
   can change. The same floor applies to `GET /v1/kdf/defaults`.
2. **Remember, per server and account, the settings that last worked** (after a successful login, an opened vault, a created account
   or a password change), and refuse settings weaker than that (fewer iterations or less memory) unless the person explicitly accepts
   them. A password change must not use defaults weaker than the account's current settings.
3. **Refuse an unknown `version`** instead of guessing (version 1 is Argon2id 0x13 with the derivation in 3.1).

The first time an account is seen there is nothing to compare with, which is why the floor is not low. A server that is malicious
from the very first contact can still choose any setting at or above the floor.

### 3.3 Login

`POST /v1/auth/login` with `{"username":"Alice","authKey":"<43 characters>"}` returns:

```json
{
  "ok": true,
  "token": "<43 characters, opaque>",
  "expiresAt": 1795694869383,
  "idleTimeoutSeconds": 900,
  "user": {"id": "292fbaf8-6d1e-4d4e-af50-f813edde3523", "username": "alice", "displayName": "Alice",
           "mustChangePassword": false, "role": "USER"},
  "allowedActions": ["files.manage", "settings.use"]
}
```

- `expiresAt` (epoch milliseconds) is the hard end of the session and is never extended.
- The session also ends `idleTimeoutSeconds` after the last keepalive.
- `username` is the canonical name. Clients need it to derive the key for a password change.
- `role` is `USER`, `ADMIN` or `SUPERADMIN`. It is a hint for the interface; the server decides on every request.
- `mfaSetupRequired` is true when a second factor is required of the account and it has none (10.7). The session works only for
  setting one up until then.
- `mustChangePassword` is true when the account is flagged (for example it was created by an admin) or when the password is
  older than the policy's expiration. Clients should require a password change before anything else.
- When the account has a second factor, a correct key does not return a session. It returns
  `{"ok":true,"mfaRequired":true,"mfaToken":"<43 characters>","expiresInSeconds":300,"methods":["totp","passkey","recovery"]}`
  and the client finishes with one of the calls in section 10.1. `methods` lists what can be used now. No session exists
  until then, and the failure counters are not cleared, so guessing the second factor is limited like guessing the password.
- Unknown user, wrong key, disabled account, pending account and locked account all produce the same
  `401 invalid_credentials`. Exactly one Argon2 verification is performed for every attempt, against a dummy hash when the
  account is not eligible, so response time does not reveal which case occurred.
- Five wrong attempts within 15 minutes lock the account for 5 minutes, then 15, 30 and 60 minutes for each further lock. A
  locked account rejects even the correct key. A successful login clears the counters.

This is the **old login (v1)**. Its key is the same at every login, so anything that sees one request can send it again. The v2 login
(section 12) replaces it: the client signs a fresh challenge instead. The old login keeps working for every account until the operator
turns it off (`vault.security.v1-login.enabled=false`, 12.2), and an account that has signed in with v2 is refused the old login.

### 3.4 Keepalive and logout

`POST /v1/auth/keepalive` has no body and returns
`{"ok":true,"expiresAt":...,"idleTimeoutSeconds":900,"allowedActions":[...]}`. Clients send one at about a third of
the idle timeout while the user is active. It refreshes `allowedActions`, so a changed permission takes effect without a
new login, and ends the session of an account that was disabled or deleted (`401 invalid_session`).

`POST /v1/auth/logout` has no body and returns `{"ok":true}`. The token is invalid afterwards.

### 3.5 Health

`GET /v1/health` returns `200 {"status":"ONLINE"}`, or `503 {"status":"FAILED"}` when the database cannot be reached.

## 4. Accounts

All account-creating requests carry the same fields:

```json
{"username":"alice","displayName":"Alice","salt":"<22 chars>","iterations":3,"memoryKiB":65536,"parallelism":4,
 "version":1,"authKey":"<43 chars>","email":"alice@example.com"}
```

`email` is required for self-registration (4.2) and optional when an admin creates an account (4.1). It is trimmed and
lower-cased, must look like an address (one `@`, a dot in the domain, at most 254 characters), and is unique across accounts
without regard to case (`409 email_taken`). Section 10.5 describes verifying it.

The client fetches the parameters from `GET /v1/kdf/defaults`
(`{"kdf":"argon2id","iterations":3,"memoryKiB":65536,"parallelism":4,"version":1}`), picks 16 random bytes as the salt
and derives `authKey` as in 3.1. The parameters in the request must equal the server's defaults, otherwise the request is
rejected with `400`, so an account cannot be registered with weak parameters. `displayName` is optional (default: the
username, at most 100 characters). The server never sees the password, so password strength rules are enforced by clients
(section 5.5).

### 4.1 Create user

`POST /v1/users` takes the fields above plus `"role":"USER"` or `"role":"ADMIN"` and an optional
`"status":"ACTIVE"` (default) or `"DISABLED"`. The caller needs `users.create`. Creating an `ADMIN` additionally requires
the caller to be an admin or the SuperAdmin, even if a policy ever grants `users.create` to ordinary accounts.
`SUPERADMIN` and any other role are rejected with `400`. An invalid `email` is rejected with `400`. The response is
`{"ok":true,"user":{"id","username","displayName","role"}}`. The new account has `mustChangePassword` set, because its
creator knows the first password.

The single SuperAdmin is not created through the API. It is created on the server with the `create-superadmin` command,
and the database permits only one.

### 4.2 Self-registration

This section describes the old registration (`POST /v1/register`), which sends an auth key. Server 3.2.0 also offers a registration
that creates an account on the v2 login from the start (12.6); current clients use it and fall back to this one only when the server
answers `404` to the v2 challenge. With `vault.security.v1-login.enabled=false` this route and `POST /v1/users` answer `404 not_found`.

Registration is off by default. The SuperAdmin selects a mode with `PUT /v1/system/registration`
(`{"mode":"DISABLED|APPROVAL|OPEN"}`).

- `DISABLED`: `POST /v1/register` returns `403 registration_closed`.
- `APPROVAL`: the account is created with status `PENDING`. It cannot sign in until an admin sets it to `ACTIVE`, and every
  admin receives a message. At most 200 accounts may wait at once (`403 registration_closed` beyond that).
- `OPEN`: the account is `ACTIVE` immediately.

Registration needs an `email` (`400` without a valid one, `409 email_taken` if another account has it). If the server can send
mail (10.5), a six digit code is mailed to it. The account works at once (`ACTIVE`, or `PENDING` in `APPROVAL` mode); the person
confirms the address inside the program after signing in, with the calls of 10.5.

`GET /v1/registration/status` (public) returns `{"ok":true,"mode":"APPROVAL","policy":{...},"passkeyLogin":false}`, where `policy` is
the password policy (5.5) clients enforce on the chosen password and `passkeyLogin` says whether the sign-in screen may offer a
passkey button (10.8). `POST /v1/register` takes the fields above without a role and
returns `{"ok":true,"status":"ACTIVE"}` or `{"ok":true,"status":"PENDING"}`. A self-registered account is always a standard
user; a `role` in the request is ignored. `mustChangePassword` is not set, because the person chose the password. Names that
resemble staff or the system (`admin`, `administrator`, `root`, `superadmin`, `system`, `support`, `security`, `owner`,
`etvaultguard`, `englandtechnologies`, `noreply`) are refused with `409 username_taken`. The endpoint is limited per
address and in total (section 8).

### 4.3 Change password

`POST /v1/auth/change-password` requires `account.change_password` and is not available to a switched-user session. The
client derives the key for the current password using the account's current salt and parameters (from prelogin), fetches
the server defaults, picks a fresh salt and derives the key for the new password:

```json
{"currentAuthKey":"<43>","salt":"<22>","iterations":3,"memoryKiB":65536,"parallelism":4,"version":1,"newAuthKey":"<43>"}
```

The response is `{"ok":true}`. A wrong current key returns `401 invalid_credentials` and counts as a failed login, so a
stolen session cannot be used to guess the password. On success the credentials are replaced, `mustChangePassword` is
cleared, and every other session of the account is revoked. The server cannot tell whether the new password equals the old
one (the salt changes the key), so clients check that themselves. `encKey` derives from the same Argon2 output, so the vault
key slot must be re-wrapped when the password changes. With a vault, the new slot travels in the same request (11.3).

### 4.4 Change username

`POST /v1/auth/change-username` with `{"newUsername":"..."}` requires `account.change_username` and returns
`{"ok":true,"username":"<canonical>"}`. A name in use returns `409 username_taken`. The key derivation does not depend on the
username, so a rename does not affect sign-in.

## 5. Administration

Every call needs a session and is checked on the server. Besides the named permission, these rules apply:

- Nobody can modify, delete, switch to or edit the access of the SuperAdmin, and nobody can do those things to themselves
  through the user list.
- Only the SuperAdmin may demote, disable, delete or edit the access of an admin. Admins manage standard users and may
  promote a standard user to admin.
- The password policy, the admin template, custom permission sets, custom permissions, the registration mode and switch user
  are SuperAdmin only.
- A switched-user session (5.6) cannot change credentials, rename, switch again, request deletion, or read the user's messages.

### 5.1 Users

- `GET /v1/admin/users` returns `{"users":[{"id","username","displayName","role","status","lastLoginAt","mfaRequired","mfaEnabled","authScheme"}]}`.
  `authScheme` is `V1` (still on the old login), `V2_PENDING` or `V2` (12.5). `status` is
  `ACTIVE`, `DISABLED` or `PENDING`. `lastLoginAt` (epoch milliseconds) is present only with `users.view_last_login`. The
  SuperAdmin row is hidden from everyone else.
- `PATCH /v1/admin/users/{id}` takes `{"role":"USER|ADMIN","status":"ACTIVE|DISABLED"}`, either field optional. Role changes
  need `users.manage`, status changes need `users.set_status`. Disabling an account revokes its sessions immediately.
  Setting a `PENDING` account to `ACTIVE` approves it.
- `DELETE /v1/admin/users/{id}` requires `users.delete`. Deleting an account removes its sessions, grants and messages.

### 5.2 Permissions, sets and access

Permissions are boolean attributes named `can.<action>`, for example `can.files.manage`, which authorize the action
`files.manage`. A permission set (template) is a named bundle of them. Two sets are built in: `user` (what every standard
user has) and `admin`. An account's role is derived from its sets (`admin` makes an admin; the SuperAdmin additionally has a
row in `system_owner`). A user's effective permissions are the union of the permissions of their sets, plus personal
additions, minus personal removals.

- `GET /v1/admin/access/templates` returns `{"ok":true,"templates":[{"name","assigned"}]}`: `user`, `admin`, then custom sets
  by name.
- **Names are sent in the body.** A name with a space (a custom set may have one) needs percent-encoding in an address, and a request
  tied to an install key (12.7) names its exact path, so the routes below take the name in a `POST` body instead:
  `POST /v1/admin/access/templates/get` `{"name":"Read only"}`, `POST /v1/admin/access/templates/update`
  `{"name":"Read only","granted":[...]}`, `POST /v1/admin/access/templates/delete` `{"name":"Read only"}` and
  `POST /v1/admin/access/permissions/delete` `{"action":"reports.view"}`. They do what the routes with the name in the address do, with
  the same rights and answers. The old routes (`GET`, `PUT` and `DELETE /v1/admin/access/templates/{name}`, `DELETE
  /v1/admin/access/permissions/{action}`) are **deprecated**: they still work, answer `Deprecation: true`, and answer `404` once the old
  login is switched off. The text below says `{name}` for either form.
- `GET /v1/admin/access/templates/{name}` returns
  `{"ok":true,"name","attributes":[{"key","description","granted","fromTemplate","custom"}]}` for every boolean permission.
- `PUT /v1/admin/access/templates/{name}` takes `{"granted":["can.x","can.y"]}`, the complete list of what the set grants. The
  `user` set needs `access.manage`; the `admin` set and every custom set are SuperAdmin only. The `admin` set can never lose
  `can.access.manage`.
- `POST /v1/admin/access/templates` takes `{"name":"Auditors","granted":["can.logs.view"]}` and creates a custom set. Names
  are 1 to 48 characters (letters, digits, spaces, `_`, `-`, starting with a letter) and unique ignoring case; `user`, `admin`,
  `superadmin`, `standard` and `root` are reserved (`409 template_exists`). At most 50 custom sets. A set never changes a
  user's role.
- `DELETE /v1/admin/access/templates/{name}` deletes a custom set and removes it from every user. The built-in sets cannot be
  deleted.
- `GET /v1/admin/access/users/{id}` returns `{"ok":true,"name","attributes":[...],"templates":[{"name","assigned"}]}`. For a
  user, `granted` is what the user effectively has and `fromTemplate` says whether one of their sets grants it.
- `PUT /v1/admin/access/users/{id}` takes `{"granted":[...]}`, the complete list of permissions the user should end up with.
  The server stores only the difference to the user's sets: a personal addition where a permission is wanted but no set grants
  it, a personal removal where a set grants it but it is not wanted, and nothing where they agree. Giving a permission back
  deletes the removal. The sets remain the single source of truth.
- `PUT /v1/admin/access/users/{id}/templates` takes `{"templates":["Auditors"]}` and sets which custom sets the user has. The
  same protections apply as for editing access.
- `POST /v1/admin/access/permissions` takes `{"action":"reports.view","description":"View reports"}`. The action is one to four
  lower-case words (letters, digits, underscores, each starting with a letter, up to 24 characters) joined by dots, at most 60
  characters in all. It creates the permission `can.reports.view` and an ALLOW policy for the action `reports.view`, so once
  granted the action appears in the holder's `allowedActions`. It has no effect until a feature checks the action. `409
  permission_exists` if the name is taken, including by a built-in action. At most 100 custom permissions.
- `DELETE /v1/admin/access/permissions/{action}` removes a custom permission with every grant of it. Built-in permissions
  answer `400`.

Changes reach signed-in users at their next keepalive.

### 5.3 Authorization hint

`allowedActions` (login and keepalive responses) lists the action names the user is allowed, computed from their effective
permissions and the access policies. It is a hint for the interface and nothing more: use it to hide or disable controls. The
server evaluates the policies again on every request, and a hidden button is not security. Only policies decided by the user's
own attributes appear in the list; a policy that depends on a specific resource is checked only when a request names the
resource. Deny policies override allow policies, and an attribute the user does not have never satisfies a condition.

### 5.4 Registration mode

`PUT /v1/system/registration` takes `{"mode":"DISABLED|APPROVAL|OPEN"}` (SuperAdmin with `system.configure`). See 4.2.

### 5.5 Password policy

`GET /v1/system/policy` (any session) and `GET /v1/registration/status` (public) return the policy;
`PUT /v1/system/policy` (SuperAdmin) replaces it:

```json
{"minLength":12,"maxLength":128,"requireUppercase":false,"requireNumber":false,"requireSpecial":false,
 "minEntropyBits":0,"expirationDays":90}
```

Lengths must be within 12 to 128 with the minimum not above the maximum, entropy 0 to 256, expiration 0 (never) to 3650 days.
The server never sees a password, so composition and strength rules are enforced by clients. The server enforces expiry
itself: login reports `mustChangePassword: true` once a password is older than `expirationDays`.

**This policy is advisory.** A modified client can register an account with any password, and a malicious server can serve a
weaker policy. The reference client keeps its own floor whatever the server says (at least 12 characters, and it refuses well-known
and obviously patterned passwords), but that is a convenience for honest users, not a guarantee. What actually limits a weak
password is the cost of the key derivation (3.2), the lockout and rate limits (8), and two-step verification (10). See
`docs/THREAT_MODEL.md` in the client repository.

### 5.6 Switch user

`POST /v1/admin/switch-user` takes `{"targetUserId":"...","currentAuthKey":"<43>"}`, where the key is derived from the
SuperAdmin's own password. A wrong key counts as a failed login. The target must be active and must not be a SuperAdmin or
the caller. The response has the same shape as a login response, for the target. The new session records the SuperAdmin who
started it (`sessions.impersonator_id`), never outlives the SuperAdmin's own session, and ends with a normal logout.

### 5.7 Deletion requests and messages

- `GET /v1/account/admins` returns `{"ok":true,"admins":[{"id","username","displayName"}]}` (active admins and the SuperAdmin).
- `POST /v1/account/deletion-request` takes an optional `{"adminId":"..."}` (omitted means all admins) and creates a message for
  each recipient.
- `POST /v1/account/messages/take` returns `{"ok":true,"messages":[{"id","body","createdAt"}]}` and marks them read.

## 6. Sessions and tokens

Tokens are 32 random bytes, returned once, and stored only as a SHA-256 hash. A session ends after 15 minutes without a
keepalive or 12 hours after login, whichever comes first. A token that is missing, wrong, expired or revoked returns
`401 invalid_session` with `WWW-Authenticate: Bearer`.

## 7. Errors

| HTTP | `error` | Meaning |
|---|---|---|
| 400 | `bad_request` | Malformed JSON or field, unacceptable parameters, or a rule such as "SuperAdmin cannot be assigned" |
| 401 | `invalid_credentials` | Unknown, wrong, disabled, pending or locked account, all alike |
| 401 | `invalid_session` | Missing, wrong, expired or revoked token |
| 403 | `forbidden` | Signed in but not allowed |
| 403 | `registration_closed` | Registration is off, or too many accounts are waiting |
| 404 | `not_found` | Unknown path (an out-of-date server answers this for newer endpoints) |
| 405 | `method_not_allowed` | Wrong HTTP method |
| 403 | `mfa_setup_required` | A second factor is required of this account and it has none: only setting one up is allowed (10.7) |
| 400 | `vault_slot_required` | The account has a vault and the password change did not carry the new key slot (11.3) |
| 409 | `vault_conflict` | The key slots changed since the client read them (`expectedRevision` is stale, 11.2) |
| 409 | `username_taken` | The username exists or is reserved |
| 409 | `email_taken` | Another account uses that email address |
| 409 | `template_exists` | A permission set with that name exists, or the name is reserved |
| 409 | `permission_exists` | A permission with that name exists |
| 401 | `invalid_dpop_proof` | The request's `DPoP` proof is wrong in some way; the answer says nothing more (12.7) |
| 401 | `use_dpop_nonce` | The proof's nonce is missing or too old; the answer carries a fresh `DPoP-Nonce` (12.7) |
| 403 | `binding_required` | The server accepts only sessions tied to an install key (12.8) |
| 411, 413 | `length_required`, `payload_too_large` | Request size rules |
| 415 | `unsupported_media_type` | Not JSON |
| 429 | `rate_limited` | Too many requests; the `Retry-After` header gives seconds |
| 503 | `service_unavailable` | The database cannot be reached |
| 500 | `server_error` | Unexpected server error |

## 8. Limits

Defaults; the operator can change them in `server.yaml`. Limits are per client address unless stated, and are checked before
any password hashing.

| Request | Limit |
|---|---|
| Login | 20 per minute, and 300 per minute in total |
| Prelogin | 60 per minute |
| Keepalive, logout and administration calls | 120 per minute |
| Health | 60 per minute |
| Change password, switch user | counted with login |
| `kdf/defaults`, `registration/status` | 30 per minute |
| Create user | 30 per minute |
| Vault key slots | 120 per minute (with keepalive) |
| Register | 5 per hour, and 30 per hour in total |
| Second step of sign-in, changing a factor or the email address | counted with login |
| Passkey polling, the passkey web page, `account/security` | 120 per minute (with keepalive) |
| A new email code | once a minute per account |
| v2 challenge (`begin`) | 60 per minute per address, and 300 per minute in total |
| v2 login, re-authentication, upgrade | counted with login |
| v2 register | counted with the old registration (5 per hour per address, 30 per hour in total) |
| Refused DPoP proofs | 30 per minute per address (`vault.limits.proof-failures-per-ip-per-minute`); then proofs from the address are skipped with `429` (12.7) |
| Wrong approval codes of a passkey sign-in | 20 per minute per address (`vault.limits.passkey-code-failures-per-ip-per-minute`), and 5 per sign-in (10.8) |

Account lockout: 5 failures in 15 minutes, then 5, 15, 30 and 60 minutes. Audit rows are kept for 30 days. The rate limiters
are held in memory, so a restart clears them; account lockouts are stored in the database.

## 9. Compatibility

Protocol v1 is served by API server 3.0.0 and later (3.1.0 added the vault key slots) and used by ETVaultGuard 11.0 and later. Earlier servers and clients used a different
protocol and database and are not compatible. A client that receives `404 not_found` for an endpoint it needs is talking to a
server older than itself. The vault key slot endpoints (section 11) are new in server 3.1.0. The v2 login, session binding, v2
registration, the approval code of a passkey sign-in and the body routes of 5.2 are new in server 3.2.0 and client 12.1; a 12.1
client that gets `404` for `/v2/auth/begin` uses the old login, unless the account has signed in with v2 on that computer (then it
refuses, 12.9). An older client works with a 3.2.0 server until the operator tightens the settings of 12.2.

## 10. Email, second factors and passkeys

A second factor is something the person has, asked for after the key from the password was accepted. Three kinds exist, and
an account can have any mix: an **authenticator app** (TOTP, RFC 6238: HMAC-SHA1, six digits, 30 seconds, so any authenticator
app works), **passkeys** (WebAuthn), and **recovery codes** for when the others are lost. An account with no second factor
signs in as before.

### 10.1 Signing in

After `POST /v1/auth/login` answers with `mfaRequired` (3.3), the client has `expiresInSeconds` (300) to finish:

- `POST /v1/auth/mfa/verify` with `{"mfaToken":"...","method":"totp","code":"123456"}` or `"method":"recovery"` and a recovery
  code (`xxxxx-xxxxx`, case and dashes ignored). The answer is a normal login response (3.3).
- Passkey: `POST /v1/auth/mfa/passkey/start` with `{"mfaToken":"..."}` returns `{"ok":true,"ceremonyId":"...","url":"https://...",
  "expiresInSeconds":300}`. The client opens `url` in the person's web browser (10.4) and calls
  `POST /v1/auth/mfa/passkey/poll` with `{"mfaToken":"...","ceremonyId":"..."}` about every two seconds. The answer is
  `{"ok":true,"status":"PENDING"}` until the browser has finished, then a normal login response. The session token goes to the
  client that holds the MFA token, never to the browser.

Rules: a wrong code, a wrong recovery code and a rejected passkey count as a failed login (same counter, same lockout as a wrong
password, audit outcome `MFA_FAILED`). Five wrong tries destroy the MFA token. A missing, expired, used-up or made-up MFA token,
and a disabled or locked account, all answer `401 invalid_credentials`. A TOTP time step is accepted once, and a recovery code
works once. The clock window is the current step and one on either side.

### 10.2 Managing factors

All of these need a session that is not a switched session (`403` otherwise). Every change also needs the password again: the
body carries `"currentAuthKey"`, the key derived from the current password as for a password change. A wrong one is
`401 invalid_credentials` and counts as a failed login.

- `GET /v1/account/security` returns `{"ok":true,"email":"..."|null,"emailVerified":false,"emailAvailable":true,"totpEnabled":false,
  "recoveryCodesLeft":0,"passkeysAvailable":true,"passkeys":[{"id","name","createdAt","lastUsedAt"}],"mfaRequired":false,
  "passkeyLogin":false,"passkeyLoginAllowed":false,"loginScheme":"V1"}`. `loginScheme` is `V1`, `V2_PENDING` or `V2`: how the account proves
  its password. A client that signed in with a passkey alone has no other way to learn it, and needs it to choose between an auth key and
  a v2 proof. A client only ever raises what it remembers from it, never lowers it.
- `POST /v1/account/mfa/totp/begin` `{"currentAuthKey"}` returns `{"ok":true,"secret":"<base32>","uri":"otpauth://totp/..."}`. The
  secret does nothing yet. `400` if an authenticator app is already on.
- `POST /v1/account/mfa/totp/confirm` `{"code"}` turns it on if the code is right (`400` if not) and returns
  `{"ok":true,"recoveryCodes":[...]}`. The list is ten codes if the account had none, otherwise empty. The codes are shown once.
- `POST /v1/account/mfa/totp/disable` `{"currentAuthKey"}`. If no other factor is left the recovery codes are deleted.
- `POST /v1/account/mfa/recovery-codes` `{"currentAuthKey"}` returns ten new codes and invalidates the old ones. `400` if the
  account has no second factor.
- `POST /v1/account/mfa/passkeys/begin` `{"currentAuthKey","name"}` returns a ceremony as in 10.1 (`503 service_unavailable` if
  the server has no passkey address, 10.6). At most ten passkeys; the name is 1 to 64 characters.
- `POST /v1/account/mfa/passkeys/poll` `{"ceremonyId"}` returns `{"ok":true,"status":"PENDING|DONE|FAILED","passkey":{...},
  "recoveryCodes":[...]}`; `recoveryCodes` is filled once, when this was the account's first second factor.
- `POST /v1/account/mfa/passkeys/{id}/delete` `{"currentAuthKey"}`.

An administrator with `users.manage` removes every second factor of a user who lost them with
`POST /v1/admin/users/{id}/mfa-reset`. The usual protections apply: nobody resets the SuperAdmin or themselves, and only the
SuperAdmin resets an admin. The password stays. On the server, `java -jar etvaultguard-api.jar reset-mfa --username=NAME` does
the same for any account, including the SuperAdmin's.

### 10.3 What the server stores

The authenticator secret is encrypted with AES-256-GCM under a key derived from the server secret, bound to the account, so a
copy of the database alone does not reveal it. Recovery codes and email codes are stored only as keyed hashes. Passkeys store
the credential id and the public key. Changing the server secret makes stored authenticator secrets unreadable (the people
affected need a reset).

### 10.4 Passkeys and the web browser

A desktop program cannot reach the platform's passkey store, but a web browser can, and that covers Apple Passwords, Google
Password Manager, Windows Hello, a password manager's passkeys and security keys. So a passkey step happens in a browser:

1. The client starts a ceremony (10.1 or 10.2) and opens the returned `https` address in the person's browser.
2. The address is `https://<origin>/v1/web/passkey/<ceremonyId>`. It serves a fixed page and script (no inline script, a strict
   Content Security Policy, `Referrer-Policy: no-referrer`) that fetch `GET .../details` (what was requested, when, from which coarse
   network, for which account if known, 10.8), then `GET .../options`, call `navigator.credentials`, and send the
   result to `POST .../finish`. The server verifies it with the Yubico WebAuthn library (challenge, origin, relying party id,
   signature, signature counter) and ends the ceremony.
3. The client polls until it is done.

The ceremony id is 256 random bits, stored only as a hash, valid five minutes, and finishes once. Passkeys are bound to the web
address (10.6): the browser refuses to use one anywhere else. A passkey is a second factor after the password. It does not
replace it, because the password also derives the key that will protect the person's data.

### 10.5 Email

`POST /v1/account/email/change` `{"currentAuthKey","email"}` sets or changes the address and clears its verified mark.
`POST /v1/account/email/send-code` mails a six digit code to an address that is not verified (once a minute;
`503 service_unavailable` if the server cannot send mail). `POST /v1/account/email/verify` `{"code"}` verifies it: a code is good
for 30 minutes and five wrong tries. Verification is not needed to sign in. It exists so a later password reset can trust the
address.

Mail is sent through the Resend HTTP API from `vault.email.from` (default `ETVaultGuard <noreply@etvg.englandtechnologies.net>`, a
sender whose domain must be verified in Resend). It is optional and off by default (`vault.email` in `server.yaml`). The API key is read
from a file named in the configuration and is never logged.

### 10.6 Server settings

`vault.webauthn.rp-id` (the host name, for example `vault.example.com`) and `vault.webauthn.origin` (`https://vault.example.com`)
must be the public address of the API, for example the Cloudflare tunnel's host name. Without them passkeys are off
(`passkeysAvailable` is false). See `docs/server.example.yaml`.

### 10.7 Requiring a second factor

An administrator (`users.manage`) requires one of a user with `PUT /v1/admin/users/{id}/mfa-requirement` `{"required":true}`,
with the usual protections (not the SuperAdmin, not oneself, an admin's account is the SuperAdmin's). The SuperAdmin can require
it of a whole group with `PUT /v1/system/mfa-policy` `{"requiredFor":"NONE|ADMINS|ALL","passkeyLoginAllowed":false}` (`ADMINS`
means admins and the SuperAdmin; `GET` returns the same two fields). The user list shows `mfaRequired` and `mfaEnabled` for each
account.

An account that must have a second factor and has none can still sign in, but the server answers `403 mfa_setup_required` to every
call except these: keepalive and logout, the security calls of 10.2, the email calls of 10.5 and a password change. The rule is
checked on every request, so it also applies to sessions that were already open when it was switched on, and it follows the
person (the `mfaSetupRequired` flag of the login response is only a hint). A required factor cannot be removed: turning off the
authenticator app, or deleting a passkey, is `403` when it would leave the account with none. A switched session is exempt, and the
SuperAdmin's own `mfa-policy` calls always work, so the SuperAdmin cannot lock themselves out of the switch.

### 10.8 Signing in with a passkey instead of the password

Off by default. The SuperAdmin allows it (`passkeyLoginAllowed`), then each person chooses it for their own account with
`POST /v1/account/mfa/passwordless` `{"currentAuthKey","enabled":true}`, which needs the password, the server's passkey address
(10.6) and at least one passkey. From then on the account does not sign in with the password: a password attempt is the same
`401 invalid_credentials` as any other refusal.

1. `POST /v1/auth/passkey/start` (no body) returns `{"ok":true,"ceremonyId","url","pollToken","expiresInSeconds","userCode"}`. No username is
   sent, so nothing reveals which accounts exist: the browser lists the person's passkeys for the site and the one they pick says
   who they are. This needs a passkey the device can find without being told which (one saved on a phone, a computer or in a
   password manager; some basic security keys cannot).
2. The client opens `url` in the browser (10.4) and **shows `userCode`** to the person: eight characters from `ABCDEFGHJKMNPQRSTUVWXYZ23456789`
   (no `0`, `O`, `1`, `I` or `L`), shown as `ABCD-EFGH`. The approval page tells the person when the request was made and from which
   coarse network, and asks them to continue only if they started it just now. The person **types the code in the browser**
   (`POST /v1/web/passkey/{id}/code` `{"code":"ABCD-EFGH"}`, any case, spaces and hyphens ignored). Until it is right the page is given
   nothing to sign: `GET .../options` and `POST .../finish` answer `400`. The code is single use, ends with the ceremony (five
   minutes), and only an HMAC of it is stored. A wrong code, a ceremony that does not exist, one that has expired and one whose code
   was already accepted all answer the same `400 bad_request`, so nothing is revealed by trying. Five wrong codes end the ceremony;
   wrong codes are also limited per address (section 8, `429`).
3. The server requires user verification (fingerprint, face, PIN), because the passkey is the only thing standing in for the password.
   When the passkey is accepted the page learns which account it belongs to and shows it ("Approve this sign-in?"); the app is given
   the session only after the person confirms (`POST /v1/web/passkey/{id}/confirm`). The approval step shows the network as an address
   with its last part hidden (for IPv6 the first 48 bits), and shows nothing when the client address is the proxy's own (loopback, a
   private range): it is the address `ClientIpResolver` resolved, which is the real one only if `vault.proxy` is configured (section 1).
4. The client polls `POST /v1/auth/passkey/poll` `{"ceremonyId","pollToken"}`. The poll token is never in the browser's address, so
   the browser cannot collect the session. The answer is `{"ok":true,"status":"PENDING"}` or a login response. A session made here is tied
   to the install key of the poll request (12.7), if it carries a proof.

**What this does not prevent.** An attacker can start a sign-in with their own key and send the person the link. The code stops the
person from approving it by accident, and the page tells them what is being approved. But a person who is talked into typing the
attacker's code and confirming gives the attacker a session for the person's account **bound to the attacker's key**, which is a
working session. Nothing on the server can tell that the person did not start it. The poll token alone claims the sign-in, whatever key
presents it. Passkey sign-in is therefore only as safe as the person's attention to what they are asked to approve. The sign-in after a
password (10.1) is not exposed this way: the attacker would need the password, and the poll must present the key of the password step.

It only works for an account that is active, not locked, has turned it on, and while the SuperAdmin allows it; a passkey of any
other account is refused. The password still derives the key that will protect the person's data, so it stays and is still needed
for that. Deleting the last passkey, or an administrator's reset (`mfa-reset`, `reset-mfa`), turns passkey sign-in off so nobody is
locked out. When it is off, a person with a passkey signs in with the password and the passkey as the second step.

## 11. Vault key slots

**Status: implemented in API server 3.1.0** (schema version 9, run `migrate` first). Server 3.0.0 does not have these endpoints (it answers `404 not_found`, see section 9).

The vault is client side. Files are encrypted on the person's computer and stay there, in a local vault folder or a place the
person chooses. **The server never receives file contents, file names or file keys.** It stores one small thing per account: the
vault key, wrapped in one or more *key slots* that only the client can open. The slots are what make a password change safe (the
new password gets a new slot holding the same vault key, so no file has to be re-encrypted) and what lets a later recovery key or
device secret be added as one more slot. The cryptography is described in the client repository's `docs/CRYPTO.md`.

A slot is opaque to the server. It checks sizes and shape, never contents, and it cannot tell whether a slot opens.

```json
{"slotId":"<uuid>","type":"PASSWORD","slotVersion":1,"kdfFlags":0,"vaultKeyVersion":1,"wrapped":"<base64url, no padding>"}
```

- `type` is `PASSWORD`, `RECOVERY` or `DEVICE`. `PASSWORD` and `RECOVERY` are used (the client makes a recovery slot with `PUT /v1/vault/slots`: the password slot unchanged and one `RECOVERY` slot); `DEVICE` is not.
- `slotVersion` is 1 for now. The server accepts 1 to 255 and does not interpret it, so a later client can introduce a new wrapping
  scheme without a server change. `kdfFlags` is a number from 0 to 255 that the client defines (bit 0 will mean a device secret is
  part of the key derivation). The server stores it and does not interpret it either.
- `vaultKeyVersion` is the generation of the vault key the slot holds, at least 1.
- `wrapped` is 16 to 512 bytes (a version 1 password slot is 60 bytes, 80 characters).

### 11.1 Read the slots

`GET /v1/vault/slots` requires `files.manage` and is not available to a switched-user session (slots are material for offline
password guessing, and the SuperAdmin does not need them). It returns
`{"ok":true,"revision":3,"slots":[...],"sync":{"available":false}}`. An account that has no vault yet gets `revision` 0 and no
slots. `revision` counts the changes to the account's slots. `sync` is explained in 11.5.

### 11.2 Replace the slots

`PUT /v1/vault/slots` requires `files.manage` and the **current password**, and is not available to a switched-user session. Body:

```json
{"currentAuthKey":"<43>","expectedRevision":3,
 "slots":[{"slotId":"...","type":"PASSWORD","slotVersion":1,"kdfFlags":0,"vaultKeyVersion":1,"wrapped":"..."}]}
```

The password is asked for again because a stolen session token could otherwise overwrite the slots with garbage (the server cannot
tell), and the owner could then no longer unlock on a new computer. A wrong `currentAuthKey` is `401 invalid_credentials` and counts
as a failed login, like in a password change.

The new list replaces the old one in one transaction and the answer is `{"ok":true,"revision":4,"slots":[...],"sync":{...}}`. Rules:

- `expectedRevision` must equal the current revision, otherwise `409 vault_conflict`. Creating the first vault is
  `expectedRevision` 0. This stops a second computer from overwriting an existing vault key with a new one.
- 1 to 8 slots, each `slotId` unique, exactly one `PASSWORD` slot, and every slot has the same `vaultKeyVersion`.
- A new vault starts at `vaultKeyVersion` 1. Once a vault exists, `vaultKeyVersion` must equal the current one, or be exactly one
  more (a vault key rotation).
- Anything else that is out of range or malformed is `400 bad_request`.

### 11.3 Changing the password with a slot

`POST /v1/auth/change-password` (4.3) takes two more fields, so the new password key and the slot that goes with it arrive together:

```json
{"currentAuthKey":"<43>","salt":"<22>","iterations":3,"memoryKiB":65536,"parallelism":4,"version":1,"newAuthKey":"<43>",
 "expectedRevision":3,"vaultSlot":{"slotId":"...","type":"PASSWORD","slotVersion":1,"kdfFlags":0,"vaultKeyVersion":1,"wrapped":"..."}}
```

- If the account has a vault (revision above 0), `vaultSlot` and `expectedRevision` are **required**: without them the request is
  `400 vault_slot_required`, so a client that does not know about slots cannot change the password and leave the vault locked.
- The server replaces the account's `PASSWORD` slot with `vaultSlot` and keeps the other slots, because a recovery slot does not
  depend on the password. `vaultSlot` must have type `PASSWORD` and the account's current `vaultKeyVersion`.
- The new credentials and the new slot are written in **one transaction**. If either fails, neither is stored. A wrong
  `currentAuthKey` still counts as a failed login and changes nothing.
- A stale `expectedRevision` is `409 vault_conflict`. The client reads the slots again and retries.
- If the account has no vault, both fields must be left out (`400 bad_request` otherwise). The response is `{"ok":true}`, and gains
  `"revision"` (the new revision) when a slot was replaced.
- A slot that fails these checks leaves the old password working: nothing is stored.

The client does the cryptography before it sends anything: it opens the current slot with the old password, wraps the same vault
key for the new password, and opens that new slot once as a check. Because the salt changes with the password, so does the key that
the slot is wrapped under.

### 11.4 What the server learns and what it can do

It learns that an account has a vault, how many slots, which types, and when they change. It cannot read the vault key, since it
never sees `encKey` or the password. A malicious server can withhold or delete the slots (the person can no longer unlock on a new
computer), and it can serve an old slot, which only opens with the old password. It cannot make a slot open for another account:
the account id is bound into the wrapping.

The client keeps a local copy of the slots (and the salt and cost from prelogin) so it can unlock without a connection.

### 11.5 Server-side sync (reserved)

A later, paid feature may let the server hold encrypted files so several computers stay in step. It is wired up but **not
available**: the `sync.available` field of 11.1 and 11.2 is always `false`, and the server setting `vault.sync.enabled` (default
false) changes nothing in this version except a warning in the log. When it exists, ciphertext will go to object storage and this
API will only hand out short-lived upload and download links, so file data will never pass through or sit on the API host. There
are no file endpoints today (a request to `/v1/vault/files` is `404 not_found`), and clients must not assume any.

Backups to a location the person owns are done by the client and do not involve the server.

## 12. The v2 login and session binding

Server 3.2.0 and client 12.1. Nothing here changes what sections 1 to 11 say for an account that is still on the old login. The design,
and why, is in `docs/LOGIN_V2_PLAN.md` of the client repository; the formats are specified in `docs/CRYPTO.md` section 11.

### 12.1 What it fixes, and what it does not

The old login sends the same key at every login, so whoever sees one login request can replay it. The v2 login sends a **signature over a
fresh challenge** instead; the server stores a public key, which is not a credential. Session binding ties a session to a key kept on
the computer (the install key) so that a stolen token is useless without it. Neither changes how the vault is protected, and neither is
end-to-end: the server (and a TLS-terminating proxy such as the Cloudflare tunnel) still sees every request.

- The public key is stored in the clear. For an account with a vault the key slot is still an offline password verifier: whoever has the
  database (or saw a slot upload) can guess passwords against it, so nothing here makes the database safe from guessing.
- The install key is a file on the person's computer, unencrypted, readable by whoever can read that user's files. **A stolen key file is
  a stolen binding.** It protects a stolen token, not malware running as the user.

### 12.2 Settings (`server.yaml`, under `vault.security`)

| Setting | Default | Meaning |
|---|---|---|
| `server-id` | none | This server's name inside every signed login; usually its public host name. Without it (or without `public-origin`) every `/v2` endpoint answers `404`. Clients compare it with the host of their configured address. |
| `public-origin` | none | The address clients use, `https://host[:port]`, nothing else. Every DPoP proof is compared with this plus the request path, never with the `Host` header. Without it binding is off. |
| `login-v2.enabled` | `true` | `false` switches the v2 endpoints off whatever the other settings are. |
| `login-v2.challenge-lifetime` | `60s` | How long a challenge can be used (5 seconds to 5 minutes). |
| `login-v2.v1-hash-retention` | `14d` | How long after an account's first v2 login its old hash is kept (for rollback); the cleanup task then clears it. |
| `v1-login.enabled` | `true` | `false` refuses the old login, every auth-key proof of the password, the old registration and `POST /v1/users`, for everyone. Accounts that are still on the old login can then not sign in. |
| `session-binding.allow-unbound` | `true` | `false` refuses a sign-in without an install-key proof (`403 binding_required`) and ends use of existing unbound sessions. Needs `public-origin`. |
| `session-binding.allow-unbound-sensitive` | `true` | `false` answers `403 binding_required` to sensitive requests (12.8) and to every request by an administrator from an unbound session. |
| `vault.limits.proof-failures-per-ip-per-minute` | `30` | Section 8. |
| `vault.limits.passkey-code-failures-per-ip-per-minute` | `20` | Section 8. |

### 12.3 Signing in

`POST /v2/auth/begin` `{"username":"Alice","schemes":["sig"]}` returns

```json
{"ok":true,"scheme":"sig","version":1,"serverId":"api.example.net","username":"alice","challenge":"<43 characters>",
 "expiresInSeconds":60,"kdf":"argon2id","salt":"<22 characters>","iterations":3,"memoryKiB":65536,"parallelism":4,"kdfVersion":1}
```

The salt and cost are real for an account and a deterministic fake for a name that does not exist, as at prelogin. The challenge is 32
random bytes, valid once, for that name, for the login purpose, and stored only as its SHA-256. The client derives the key
(`CRYPTO.md` 11.1), checks that `serverId` is the host of the address it was configured with (and stops if not), checks the Argon2
settings as it does at prelogin, signs the transcript (`CRYPTO.md` 11.2), and sends

`POST /v2/auth/login` `{"username","challenge","signature"}` (base64url). The answer is the login response of 3.3 (a session, or
`mfaRequired` and a second step, 10.1). The server rebuilds the transcript from what it knows, never from the body, uses the challenge
up first, and verifies against the account's key. An unknown, disabled, pending, locked or passkey-only account, a challenge that is
unknown, used, expired or for another name, and a wrong signature are all the same `401 invalid_credentials`, with the same work.
A wrong signature counts toward the lockout; an unusable challenge, and a login for an account that has no v2 key yet, do not.

### 12.4 Proving the password again

An account on v2 does not send `currentAuthKey`; the server refuses it (uniform `401`). It sends `"reauth":{"challenge","signature"}`
instead, where the challenge comes from `POST /v2/auth/reauth/begin` (session, no body; answer as 12.3) and the signature is over the
`etvg-reauth-v2` transcript, whose install thumbprint field is the thumbprint of the key the session is bound to (or empty). A wrong proof
counts as a failed login. `reauth` replaces `currentAuthKey` on: `POST /v1/auth/change-password`, `POST /v1/account/mfa/totp/begin`,
`.../totp/disable`, `.../recovery-codes`, `.../passkeys/begin`, `.../passkeys/{id}/delete`, `.../passwordless`,
`POST /v1/account/email/change`, `POST /v1/admin/switch-user` and `PUT /v1/vault/slots`. `POST /v1/auth/change-password` for a v2
account carries `reauth`, `newPublicKey` (base64url) and `newKeySignature` (the new key's signature over the `etvg-register-v2`
transcript for the same challenge, the new salt and the new cost) and no auth key.

### 12.5 Moving an account from the old login to v2

After a sign-in with the old login the client registers the account's key: `POST /v2/auth/upgrade/begin` (session) then
`POST /v2/auth/upgrade` `{"currentAuthKey","publicKey","challenge","signature","mfa":{"method","code"}}`. The old proof is still
required (a stolen session cannot register a key), the key signs the `etvg-register-v2` transcript (this proves it is held), and an
account with an authenticator app must also give a fresh code (`mfa`, omitted otherwise). The answer is `{"ok":true,"scheme":"V2_PENDING"}`.

The account then has three states, `auth_scheme` in the database:

- `V1`: signs in with the old login.
- `V2_PENDING`: has a key, and the old login **still works** until the first v2 sign-in. The client signs in with v2 right after the
  upgrade so the account is not left here.
- `V2`: set by the first successful v2 sign-in, or by the first right v2 proof of the password. The old login is refused. The old hash is kept for `v1-hash-retention` (14 days) so the
  operator can roll back with `reset-login-scheme`, and is then cleared. Changing the password on a v2 account stores no new old hash and
  **removes the rollback**: after it the command refuses.

An account that signs in with a passkey alone never uses the password login, so the automatic upgrade at a password sign-in never
runs for it. It is upgraded **from the passkey session instead**: the client reads `loginScheme` from `GET /v1/account/security`, and for
an account still on `V1` asks the person for the password once and makes the same `POST /v2/auth/upgrade` request as above (the old proof
of the password, the new key signing the transcript, a fresh code when the account has an authenticator app). It makes no v2 sign-in
afterwards, because the server refuses both password logins for such an account, so the account stays `V2_PENDING` until the first **right
v2 proof of the password** on a sensitive request (`reauth`, section 5): that proof shows the key works end to end, exactly as a first v2
sign-in does, and makes the account `V2` (the retention period for the old hash starts then). The client offers the upgrade again at
every passkey sign-in until it is done.

### 12.6 Registering with v2

`POST /v2/auth/register/begin` `{"username"}` (public) returns `{"ok":true,"scheme":"sig","version":1,"serverId","username","challenge",
"expiresInSeconds"}` for any name, taken or not. `POST /v2/auth/register` takes the fields of 4.2 without `authKey` and with
`publicKey`, `challenge` and `signature`: the client chose the salt and takes the cost from `GET /v1/kdf/defaults` (it must equal the
server's defaults), and signs the `etvg-register-v2` transcript (server id, username, challenge, public key, install thumbprint, salt,
cost). The account is stored as `V2`, with no old hash. The registration mode, the limits, the reserved names, the required email and
its verification are those of 4.2. A challenge that is unknown, used, expired or for another name, and a signature that does not
verify, are the same `401 invalid_credentials`; a malformed value is `400`. `POST /v2/users` does the same for a user with
`users.create` and takes `role` and `status` as 4.1; the account must change its password at its first sign-in.

The `create-user` and `create-superadmin` commands derive the key on the server host and create a `V2` account when the server serves
v2 (`--scheme=v1` or `--scheme=v2` overrides), so an account they create can sign in after the old login is switched off.

### 12.7 Session binding

When `public-origin` is set, every response carries `DPoP-Nonce`. A client that has a key sends, with each request that carries a session
token, and with each request that signs in:

- `Authorization: DPoP <token>` (a bound session is refused under `Bearer`), and
- `DPoP: <proof>`, a JWT (RFC 9449) with header exactly `{"typ":"dpop+jwt","alg":"EdDSA","jwk":{"kty":"OKP","crv":"Ed25519","x":...}}`
  and claims `jti` (new every time), `htm`, `htu` (the configured origin plus the exact request path, no query), `iat` (within a minute of
  the server's clock), `nonce` (from a recent `DPoP-Nonce`, valid five minutes), `ath` (base64url SHA-256 of the token; absent without a
  token) and, when there is a body, `cdg` (base64url SHA-256 of the body), and
- for a body, `Content-Digest: sha-256=:<standard base64>:` (RFC 9530), equal to `cdg`. A request without a body has neither.

The proof is parsed strictly: three canonical base64url parts, at most 1024 characters, no other header or claim member, no repeated
JSON key, UTF-8 only, a canonical Ed25519 point and signature. The thumbprint (RFC 7638) of the key is written to the session when it is
made, and every later request must present a proof made with that key, once (`jti` is remembered for two minutes). Every refusal is
`401 invalid_dpop_proof`, with no detail. A missing or stale nonce is `401 use_dpop_nonce` with a fresh `DPoP-Nonce`; the client retries
once. A client whose clock is more than a minute off gets `invalid_dpop_proof`, and shows "check your system clock".

An address that causes more than 30 refused proofs in a minute has its proofs skipped with `429` for the rest of the window; a refused
proof costs about 0.4 ms of server time before any other limit applies, so this is a cheap guard, not a defence against a flood. A stale
nonce is not counted. The limiter is per process.

The replay memory is per process. After a **restart**, a captured request can be replayed for up to a minute. The nonce works across
restarts and instances. The paths a client signs must need no percent-encoding; the server compares the raw path it received.

The thumbprint of the proof on the login request is part of what the login signature covers, so something that strips or swaps the proof
makes the signature fail. The second step of a sign-in (10.1) must present the same key as the first.

### 12.8 Unbound sessions

A session made without a proof is unbound and uses `Bearer`. By default it works as before. With `allow-unbound-sensitive=false` it gets
`403 binding_required` for the sensitive requests: everything under `/v1/admin/` and `/v1/system/`, `change-password`,
`change-username`, every non-`GET` request under `/v1/account/mfa/` and `/v1/account/email/`, `deletion-request`, `PUT /v1/vault/slots`
and `/v2/auth/upgrade`, `/v2/auth/upgrade/begin`, `/v2/auth/reauth/begin`, and for every request of an account whose role is admin.
With `allow-unbound=false` no session may be unbound: such a sign-in is refused, after the credentials are checked, with
`403 binding_required`, and existing unbound sessions stop working. A session made by switching user is bound to the SuperAdmin's key.

### 12.9 What a client does

Client 12.1 asks for a v2 challenge first. If the server has no v2 (`404`) it uses the old login. If the signature is refused it tries the
old login with the same derived key **only** for an account that has never signed in with v2 on that computer (a record of this is kept
in `scheme-pins.json`); once it has, the old login is never used for it again unless the person resets it, and a server that then offers
only the old login is refused. A record that cannot be read closes the old login for every account until the person resets it. After an
old-login sign-in the client upgrades the account and signs in with v2 once. An account with an authenticator app is asked for a fresh
code (at most three tries, then the upgrade is cancelled). The install key is created on first run; a damaged key file is replaced only
after the person confirms, and sessions bound to the old key then stop working.
