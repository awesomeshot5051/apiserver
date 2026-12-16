# Deploying the API server

The server is one jar, built on a development machine and copied to the API host. It has two modes:

| Command | What it does |
|---|---|
| `java -jar etvaultguard-api.jar` | Starts the HTTPS service |
| `java -jar etvaultguard-api.jar migrate` | Applies database migrations, then exits |
| `java -jar etvaultguard-api.jar create-superadmin [--scheme=v1\|v2]` | Asks for username and password and creates the one SuperAdmin, then exits |
| `java -jar etvaultguard-api.jar create-user --username=NAME [--display-name=TEXT] [--template=user\|admin] [--scheme=v1\|v2]` | Creates an account, then exits |
| `java -jar etvaultguard-api.jar reset-login-scheme --username=NAME` | Puts an upgraded account back on the old login, while its old hash still exists (section 9) |

Without `--scheme`, the two account commands create a **v2** account when the server serves v2 (`server-id` and `public-origin` are set) and an
old-login account otherwise. A v2 account can sign in only with client 12.1 or later; it can sign in after the old login is switched off.

Needs Java 25 on the server.

## 1. Build

```bash
./gradlew bootJar
```

The result is `build/libs/etvaultguard-api.jar`. Copy it to the server, for example to `/opt/etvaultguard/`.

## 2. Files on the server

| Path | Content | Permissions |
|---|---|---|
| `/opt/etvaultguard/etvaultguard-api.jar` | the jar | `root`, read-only |
| `/etc/etvaultguard/server.yaml` | secrets and database address (start from `docs/server.example.yaml`) | `etvg-api` only, `600` |
| `/etc/etvaultguard/tls/fullchain.pem` | the API's HTTPS certificate chain | `etvg-api` only |
| `/etc/etvaultguard/tls/privkey.pem` | its private key | `etvg-api` only, `600` |
| `/etc/etvaultguard/db-tls/ca-cert.pem` | CA certificate that signed the database server's certificate | readable by `etvg-api` |

Create a service account with no login: `useradd --system --home /nonexistent --shell /usr/sbin/nologin etvg-api`.

Use another directory by setting `VAULT_CONFIG_DIR` (for `server.yaml`) and `VAULT_TLS_DIR` (for the certificate files).

## 3. HTTPS certificate

There is no reverse proxy, so Spring Boot terminates TLS itself on port 8443. The server refuses to start if the certificate cannot be read. It never falls back to plain HTTP. Only TLS 1.3 and 1.2 are enabled.

You need a certificate for the host name clients use (`api.example.com` in the examples below). A Let's Encrypt certificate works. If the server is not reachable from the internet, the DNS-01 challenge is usually the practical one. Whatever tool you use, it must end by writing `fullchain.pem` and `privkey.pem` to the TLS directory. The service watches those files and loads a renewed certificate without a restart.

To use port 443 instead of 8443, set `server.port: 443` in `server.yaml` and give the service `AmbientCapabilities=CAP_NET_BIND_SERVICE` in the unit below.

## 3a. Behind a Cloudflare tunnel

The server decides who a client is from the TCP peer address. With a tunnel in front, that address is the tunnel process for every user, so one person's failed logins would count against everybody and could lock them all out. Tell the server which peer is your tunnel and it will read the real address from the `CF-Connecting-IP` header, from that peer only:

```yaml
vault:
  proxy:
    trusted-addresses: ["127.0.0.1", "::1"]   # where cloudflared connects from
```

Anyone who reaches the port directly is not on that list, so their header is ignored and they cannot pretend to be someone else. Do not list an address that other machines can use. If the tunnel runs on another host, list that host's address instead. A bad entry stops the server at startup.

## 4. Database connection

The URL in `server.yaml` should use `sslMode=verify-full` so the server checks the database's identity, not just encrypts. Check this once after installing: start the service and confirm `/v1/health` returns `ONLINE`. If the connection fails with a certificate or host name error, either fix the certificate's host name or switch to `sslMode=verify-ca`. The `etvg_api` and `etvg_migrate` accounts already require SSL on the database side.

## 5. First run, in this order

```bash
# as the service account, from the directory holding the jar
sudo -u etvg-api java -jar etvaultguard-api.jar migrate
```

On an empty database this creates the whole schema. On a database that already holds the version 2 schema (the layout that existed before migrations were introduced), it records that schema as version 2 (the baseline) and applies the later migrations: `V3` (the `system_owner` table that records the one SuperAdmin), `V4` (switch user, messages, system settings and the password change date), `V5` (custom permissions) and `V6` (the pending account status for self-registration). Expect `Successfully applied ... migrations ... now at version v6` (later releases go further; the 3.2.0 release ends at v12). It uses the `etvg_migrate` account. Flyway prints a warning that MariaDB 12.3 is newer than the newest version it was verified with (11.7). That is expected and harmless.

Create your SuperAdmin account on the server, like `adduser`. It needs a real terminal (the password is typed hidden):

```bash
sudo -u etvg-api java -jar etvaultguard-api.jar create-superadmin
```

It asks for the username, a display name (Enter keeps the username) and the password twice (12 to 128 characters). It works only while no SuperAdmin exists, and the database guarantees there can never be a second one. The SuperAdmin has the `admin` template plus a row in `system_owner`.

From then on, the SuperAdmin and any admin create accounts in the client (Create user). Only admins and the SuperAdmin may create admins. The `create-user` command still exists as an emergency tool (for example to recover when nobody can sign in). It cannot create a SuperAdmin.

Then start the service (see below) and check it:

```bash
curl https://api.example.com:8443/v1/health
# {"status":"ONLINE"}
```

Later schema changes are new files `V7__...sql` and up in `src/main/resources/db/migration`. After deploying a jar that contains one, run `migrate` again before starting the service.

### Check the server version after deploying

If the client says "The server does not support this yet", the server is older than the app (it answered `404 not_found` for a path it does not have). Deploy the newest jar and run `migrate`. A quick check: `curl -s https://api.example.com:8443/v1/kdf/defaults` returns the Argon2 parameters on a current server and `{"ok":false,"error":"not_found"}` on an old one.

### Letting people register themselves

Off by default. To allow it, sign in as the SuperAdmin, open System Configuration and pick under Self-registration:
"Anyone, an admin approves first" (recommended: new accounts wait, and you approve them in Manage Users by setting
their status to Enabled) or "Anyone, active at once". Anyone who can reach the server can then create an account, so
with the open mode expect strangers if the server is on the internet. Registration is limited to 5 per address and
30 in total per hour (`vault.limits.register-per-ip-per-hour`, `register-global-per-hour` in `server.yaml`).

## 6. systemd unit

Example `/etc/systemd/system/etvaultguard-api.service`:

```ini
[Unit]
Description=ETVaultGuard API
After=network-online.target
Wants=network-online.target

[Service]
User=etvg-api
Group=etvg-api
Environment=VAULT_CONFIG_DIR=/etc/etvaultguard
ExecStart=/usr/bin/java -jar /opt/etvaultguard/etvaultguard-api.jar
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyPaths=/etc/etvaultguard /opt/etvaultguard
# Needed only if you set the port below 1024:
# AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

Then `systemctl daemon-reload && systemctl enable --now etvaultguard-api`. Logs go to the journal: `journalctl -u etvaultguard-api`.

## 7. What gets logged

Logins, failures and rate-limit events are logged with the client address and the normalized username. Passwords, auth values and tokens are never logged. The `login_attempts` table keeps a keyed hash of the username instead of the name. A scheduled task removes ended sessions after a day and audit rows after 30 days.

## 8. Operating notes

- **Rate limits and lockout** are kept as described in `docs/server.example.yaml`. The per-address and global login limits are held in memory, so a restart clears them. Account lockouts are stored in the database and survive restarts.
- **A locked account** shows the same `invalid_credentials` response as a wrong password. To unlock one by hand: `UPDATE users SET locked_until = NULL, failed_attempts = 0, lockout_count = 0 WHERE username = 'name';`
- **Disabling an account:** `UPDATE users SET status = 'DISABLED' WHERE username = 'name';`. Its sessions stop working at the next keepalive.
- **Changing a template** (adding a `can.*` attribute to `user`, for example) applies to every holder on their next keepalive, within the session's idle timeout.
- **Address limiting** uses the socket address unless trusted proxies are configured (section 3a).

## 9. Rolling out the v2 login and session binding (server 3.2.0, client 12.1)

Read [API.md](API.md) section 12 for what each setting does and [docs/server.example.yaml](server.example.yaml) for the exact keys. **What to
know first, stated plainly:**

- The install key a client keeps is in the **system keyring** when the client finds one (Linux libsecret has been run; Windows and macOS have
  not) and otherwise in an **unencrypted file**. A stolen key file is a stolen binding, and a program running as the user can ask the keyring
  for the key. Binding protects a stolen token, not a computer that is compromised.
- For an account with a vault, the key slot is still a verifier that someone with the database can guess passwords against. Nothing in
  this rollout makes the database safe from guessing.
- The replay memory and the proof-failure limiter are **per process**. After a restart, a captured request can be replayed for up to a
  minute. A shared address (one office, one household) shares one allowance of 30 refused proofs a minute.
- An account moved to v2 is `V2_PENDING` until its first v2 sign-in, or its first right v2 proof of the password; the old login still works
  during that time. A password change on a v2 account clears its old hash and removes the `reset-login-scheme` rollback.
- **Passkey-only accounts** never use the password login, so the automatic upgrade at a password sign-in never runs for them. Client 12.1
  offers the upgrade after a passkey sign-in: the person types the password once. The account is then `V2_PENDING`, and it becomes `V2` at
  its first right v2 proof of the password (any sensitive action), because it can never make a v2 sign-in. **Upgrade such accounts before
  step 6.** With the old login off they can still sign in with the passkey but can do no sensitive action, and the upgrade can no longer be
  made. This needs a server build that reports `loginScheme` (9.1).
- **Vault recovery keys** (client 12.1) are ordinary `RECOVERY` key slots in the slots endpoint. Nothing changed on the server for them, and
  a password change keeps them.
- Sign-in with a passkey alone has a residual risk: a person who is talked into typing an attacker's code and confirming gives the
  attacker a session bound to the attacker's key.
- **Cloudflare:** only `DPoP-Nonce` is verified to pass through the tunnel so far. `DPoP`, `Content-Digest`, `Authorization: DPoP ...`,
  `WWW-Authenticate` and `Date` (clients use it to detect a wrong clock) have not been checked, and neither has path handling. Verify them
  (step 4) before relying on binding.
- The key-file permission code for **Windows and macOS** has never been run.

### 9.1 Before you start

1. **Back up the database.** V10 and V11 are already applied and are not touched. This release adds **V12** (passkey approval codes, the
   `CONFIRM` ceremony state, and the `REGISTER` challenge purpose). Migrations only go forward; there is no way to un-apply V12.
2. Build the jar (`./gradlew bootJar`) and copy it next to the old one, but do not start it yet. **The 3.2.0 jar needs V11, and the passkey
   and registration code needs V12**, so the schema must be migrated before it starts.
3. **Check the jar you are about to deploy.** The jar in `build/libs` is only as new as your last `./gradlew bootJar`, and a 3.2.0 jar built
   before 2026-12-16 does not report `loginScheme`, so a client cannot offer a passkey-only account the upgrade. This must print 1 or more:
   `unzip -p etvaultguard-api.jar 'BOOT-INF/classes/net/englandtechnologies/vaultapi/mfa/MfaDtos*SecurityStatusResponse.class' | grep -a -c loginScheme`
4. **Check the trusted proxy block in your production `server.yaml` before testing** (section 3 shows it). The per-address limits (30 refused
   proofs a minute, 20 wrong passkey codes a minute, and the login, prelogin and registration limits that were there before) key on the
   client address. Behind cloudflared every request comes from the tunnel unless `vault.proxy.trusted-addresses` and
   `client-ip-header: CF-Connecting-IP` are set. If they are not, the whole internet shares one bucket: someone sending 30 bad proofs a
   minute makes every request that carries a proof answer `429` (requests with no proof, such as an old client's sign-in, are not
   affected), and anyone can use up the wrong-code allowance of every passkey-alone sign-in. The "network" shown on the approval page is
   empty without it.

### 9.2 The order

| Step | Action | Settings (`/etc/etvaultguard/server.yaml`) |
|---|---|---|
| 1 | Stop the service, run `sudo -u etvg-api java -jar etvaultguard-api.jar migrate` (expect one migration, to version 12), start 3.2.0. **Server first.** | none new: v2 stays off (404) and nothing changes for clients |
| 2 | Turn the v2 login and binding on. Restart. Old clients keep working. | `server-id: "api.englandtechnologies.net"` and `public-origin: "https://api.englandtechnologies.net"` (exactly what clients use) under `vault.security`; leave the rest at the defaults |
| 3 | Verify the tunnel (section 9.3). Ship client 12.1. Each account is upgraded on its first sign-in with 12.1; a passkey-only account is upgraded when its owner types the password after a passkey sign-in. Watch the list of accounts still on the old login (`GET /v1/admin/users` shows `authScheme`). | |
| 4 | When every client you care about is 12.1: refuse sensitive actions from unbound sessions. | `session-binding.allow-unbound-sensitive: false` |
| 5 | Later: refuse unbound sign-ins altogether. | `session-binding.allow-unbound: false` |
| 6 | Last, and only when no account you need is still on the old login (an account on it cannot sign in afterwards): switch the old login off. **An account that signs in with a passkey alone is on the old login until its owner has typed the password once after a passkey sign-in with client 12.1 or later** (the client offers it). With the old login off such an account still signs in with its passkey but can no longer do any sensitive action (change the password, the security settings, the vault slots), and the upgrade can no longer be made, because it needs the old proof. | `v1-login.enabled: false` |

Do each step on its own and watch the log for a day before the next. After step 6 the old routes that carry a name in the address
(`/v1/admin/access/templates/{name}`, `/v1/admin/access/permissions/{action}`) answer 404, and so do `POST /v1/register` and `POST /v1/users`.

Accounts created with `create-user` or `create-superadmin` are v2 accounts once step 2 is done (add `--scheme=v1` to force an old one).

### 9.3 What must pass through Cloudflare, and how to check

Request headers `DPoP`, `Content-Digest` and `Authorization` (the value `DPoP <token>`) must reach the server **unchanged**, the request path
must not be rewritten (no extra or merged slashes, no decoded percent-escapes), and response headers `DPoP-Nonce`, `WWW-Authenticate` and
`Date` must reach the client. A header allow-list in the tunnel would break binding. Check:

```bash
# DPoP-Nonce on every response (confirmed so far):
curl -si https://api.englandtechnologies.net/v1/health | grep -i '^dpop-nonce'
# Date: the client compares it with its own clock
curl -si https://api.englandtechnologies.net/v1/health | grep -i '^date'
```

The request headers can only be confirmed with a real client 12.1 sign-in: if `/v2/auth/login` answers `401 invalid_dpop_proof` for a
client whose clock is right, something changed a header, the body or the path. The server never logs a proof, a token or a nonce and gives
no reason for a refusal, so to see where a header is lost compare what the client sent with the tunnel's own request log.

### 9.4 Rolling back

| Situation | What to do |
|---|---|
| Binding or v2 misbehaves, nobody has upgraded yet | Remove `public-origin` (or `server-id`) and restart: the `/v2` endpoints answer 404 and sessions are not bound again. Sessions that were bound stop working; people sign in again. |
| A setting was too strict | Put the setting back (`allow-unbound: true`, `allow-unbound-sensitive: true`, `v1-login.enabled: true`) and restart. |
| One account upgraded and must go back | `sudo -u etvg-api java -jar etvaultguard-api.jar reset-login-scheme --username=NAME`. It works only while the account's old hash still exists: not after `v1-hash-retention` (14 days) has passed since its first v2 sign-in, and **not after the person changed the password** (that clears the old hash). Otherwise it refuses and changes nothing. |
| An account was created as v2 (registration, `POST /v2/users`, or a command) | It never had an old hash, so it cannot go back. |
| The whole release | Do **not** start a jar older than 3.2.0 against this database once any account is v2 or any V12 data exists: 3.1.0 cannot sign in an account that has no old hash, and V10 to V12 cannot be undone. Restore the backup from step 9.1 instead, which also discards what happened since. |

**Rollback after testing.** Registering a test account with client 12.1 creates a v2 account with no old hash, and so does an account made by
`create-user` or `create-superadmin` (they are v2 by default; `--scheme=v1` makes an old-login account). After that an older jar cannot be
started safely. The way back is the backup from 9.1, or deleting the test accounts first. So take the backup, keep **one existing admin on
the old login** until the new flow works for you, and do not create your only admin with the command's default.

### 9.5 After the restart

A restart empties the replay memory and the failure limiters. Challenges, nonces' validity and sessions are in the database or stateless and
survive. Passkey approval codes expire with their five-minute ceremony.

### 9.6 What to look at

- `GET /v1/health` is `ONLINE`; the log has no "The v2 login is off" warning once step 2 is done.
- A new `sessions.install_id` is written for a client 12.1 sign-in.
- `users.auth_scheme` moves `V1` to `V2_PENDING` to `V2`; `SELECT COUNT(*) FROM users WHERE auth_scheme = 'V1'` is what is left for step 6.
  `SELECT username, auth_scheme FROM users;` shows each account. A passkey-only account is `V2_PENDING` after the person typed the password
  once, and `V2` after its next sensitive action (for example opening the Security window and changing a setting).
