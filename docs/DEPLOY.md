# Deploying the API server

The server is one jar, built on a development machine and copied to the API host. It has two modes:

| Command | What it does |
|---|---|
| `java -jar etvaultguard-api.jar` | Starts the HTTPS service |
| `java -jar etvaultguard-api.jar migrate` | Applies database migrations, then exits |
| `java -jar etvaultguard-api.jar create-superadmin` | Asks for username and password and creates the one SuperAdmin, then exits |
| `java -jar etvaultguard-api.jar create-user --username=NAME [--display-name=TEXT] [--template=user\|admin]` | Creates an account, then exits |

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

On an empty database this creates the whole schema. On a database that already holds the version 2 schema (the layout that existed before migrations were introduced), it records that schema as version 2 (the baseline) and applies the later migrations: `V3` (the `system_owner` table that records the one SuperAdmin), `V4` (switch user, messages, system settings and the password change date), `V5` (custom permissions) and `V6` (the pending account status for self-registration). Expect `Successfully applied ... migrations ... now at version v6`. It uses the `etvg_migrate` account. Flyway prints a warning that MariaDB 12.3 is newer than the newest version it was verified with (11.7). That is expected and harmless.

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
