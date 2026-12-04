# API reference

Protocol version: **v1** (paths start with `/v1`). Implemented by ETVaultGuard API server 2.0.0 and used by
ETVaultGuard 10.0. The server implementation is authoritative; where this document and the server disagree, the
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
| `POST /v1/auth/keepalive` | session | Extend the session and refresh `allowedActions` |
| `POST /v1/auth/logout` | session | End the session |
| `POST /v1/auth/change-password` | session | Change the caller's password |
| `POST /v1/auth/change-username` | session | Rename the caller |
| `GET /v1/kdf/defaults` | public | Argon2 parameters for new accounts |
| `GET /v1/registration/status` | public | Registration mode and password policy |
| `POST /v1/register` | public | Create an account for oneself, if registration is open |
| `POST /v1/users` | session, `users.create` | Create a standard user or an admin |
| `GET /v1/admin/users` | session, `users.manage` | List users |
| `PATCH /v1/admin/users/{id}` | session | Change a user's role or status |
| `DELETE /v1/admin/users/{id}` | session, `users.delete` | Delete a user |
| `GET /v1/admin/access/templates` | session, `access.manage` | List permission sets |
| `POST /v1/admin/access/templates` | SuperAdmin | Create a custom permission set |
| `GET /v1/admin/access/templates/{name}` | session, `access.manage` | Read a set |
| `PUT /v1/admin/access/templates/{name}` | session, `access.manage` (see 5.2) | Replace what a set grants |
| `DELETE /v1/admin/access/templates/{name}` | SuperAdmin | Delete a custom set |
| `GET /v1/admin/access/users/{id}` | session, `access.manage` | Read a user's effective permissions |
| `PUT /v1/admin/access/users/{id}` | session, `access.manage` | Set a user's permissions |
| `PUT /v1/admin/access/users/{id}/templates` | session, `access.manage` | Set a user's custom sets |
| `POST /v1/admin/access/permissions` | SuperAdmin | Create a custom permission |
| `DELETE /v1/admin/access/permissions/{action}` | SuperAdmin | Delete a custom permission |
| `GET /v1/system/policy` | session | Read the password policy |
| `PUT /v1/system/policy` | SuperAdmin | Change the password policy |
| `PUT /v1/system/registration` | SuperAdmin | Set the registration mode |
| `POST /v1/admin/switch-user` | SuperAdmin | Start a session as another user |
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
4. `encKey` is the same HKDF with the info string `etvg-enc-v1`. It never leaves the client and is reserved for
   encryption features.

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
- `mustChangePassword` is true when the account is flagged (for example it was created by an admin) or when the password is
  older than the policy's expiration. Clients should require a password change before anything else.
- Unknown user, wrong key, disabled account, pending account and locked account all produce the same
  `401 invalid_credentials`. Exactly one Argon2 verification is performed for every attempt, against a dummy hash when the
  account is not eligible, so response time does not reveal which case occurred.
- Five wrong attempts within 15 minutes lock the account for 5 minutes, then 15, 30 and 60 minutes for each further lock. A
  locked account rejects even the correct key. A successful login clears the counters.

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
 "version":1,"authKey":"<43 chars>"}
```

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
`SUPERADMIN` and any other role are rejected with `400`. The response is
`{"ok":true,"user":{"id","username","displayName","role"}}`. The new account has `mustChangePassword` set, because its
creator knows the first password.

The single SuperAdmin is not created through the API. It is created on the server with the `create-superadmin` command,
and the database permits only one.

### 4.2 Self-registration

Registration is off by default. The SuperAdmin selects a mode with `PUT /v1/system/registration`
(`{"mode":"DISABLED|APPROVAL|OPEN"}`).

- `DISABLED`: `POST /v1/register` returns `403 registration_closed`.
- `APPROVAL`: the account is created with status `PENDING`. It cannot sign in until an admin sets it to `ACTIVE`, and every
  admin receives a message. At most 200 accounts may wait at once (`403 registration_closed` beyond that).
- `OPEN`: the account is `ACTIVE` immediately.

`GET /v1/registration/status` (public) returns `{"ok":true,"mode":"APPROVAL","policy":{...}}`, where `policy` is the
password policy (5.5) clients enforce on the chosen password. `POST /v1/register` takes the fields above without a role and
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
one (the salt changes the key), so clients check that themselves. `encKey` derives from the same Argon2 output, so an
encryption feature must re-wrap anything `encKey` protects when the password changes.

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

- `GET /v1/admin/users` returns `{"users":[{"id","username","displayName","role","status","lastLoginAt"}]}`. `status` is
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
| 409 | `username_taken` | The username exists or is reserved |
| 409 | `template_exists` | A permission set with that name exists, or the name is reserved |
| 409 | `permission_exists` | A permission with that name exists |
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
| Register | 5 per hour, and 30 per hour in total |

Account lockout: 5 failures in 15 minutes, then 5, 15, 30 and 60 minutes. Audit rows are kept for 30 days. The rate limiters
are held in memory, so a restart clears them; account lockouts are stored in the database.

## 9. Compatibility

Protocol v1 is served by API server 2.0.0 and used by ETVaultGuard 10.0. Earlier servers and clients used a different
protocol and database and are not compatible. A client that receives `404 not_found` for an endpoint it needs is talking to a
server older than itself.
