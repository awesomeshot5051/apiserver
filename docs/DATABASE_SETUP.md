# Database setup

Database: `etvaultguard` on MariaDB 12.3.4 (needs 10.7 or newer for the native `uuid` type).

The schema is kept as Flyway migrations, so an empty database can be built from scratch and later changes are tracked.

## Accounts

| Account | Host | Rights | Used by |
|---|---|---|---|
| `etvg_api` | `<api-host>` | `SELECT, INSERT, UPDATE, DELETE` on `etvaultguard.*`, SSL required | The running API service |
| `etvg_migrate` | `<api-host>` | `SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER` on `etvaultguard.*`, SSL required | The `migrate` command only |

`<api-host>` is the address the API server connects from. Create both accounts with `REQUIRE SSL`. Passwords and client certificates are never stored in the repo. They go in the server-side config file (see `docs/DEPLOY.md`).

## Migrations

Files are in `src/main/resources/db/migration`:

| File | Content |
|---|---|
| `V1__baseline_schema.sql` | All 11 tables, in foreign key order, copied from the live schema |
| `V2__seed_access_control.sql` | 17 attribute definitions, the `user` and `admin` templates, 17 allow policies |
| `V3` to `V6` | The SuperAdmin table, admin features (switch user, messages, settings), custom permissions, the pending account status |
| `V7__email_and_two_factor.sql` | Email address on accounts, and the tables for authenticator apps, recovery codes, passkeys, sign-in challenges, passkey ceremonies and mailed codes |

A database that already contains the V2 layout but no Flyway history is baselined at version 2: Flyway records V1 and V2 as done and never runs them there. Any future change is a new numbered file, applied with `java -jar etvaultguard-api.jar migrate`.

Do not change the schema by hand. Add a migration instead, so the repo keeps matching the database.

## Tables

| Table | Purpose |
|---|---|
| `users` | Accounts: public KDF inputs (salt, iterations, memory, parallelism), Argon2id hash of the client auth value, status, lockout counters |
| `sessions` | Issued tokens, keyed by the SHA-256 of the token, with idle and absolute expiry |
| `login_attempts` | Audit trail and rate limit data |
| `attribute_definitions` | The known attributes (`can.files.manage` and so on) |
| `attribute_templates`, `template_attributes` | Named bundles of attributes (`user`, `admin`) |
| `user_templates`, `user_attributes` | What each user is granted |
| `policies`, `policy_conditions` | Allow and deny rules over attributes |
| `resource_attributes` | Attributes attached to resources (not used by login) |
| `user_totp`, `recovery_codes`, `passkeys` | Second factors. The authenticator secret is stored encrypted; recovery codes only as keyed hashes |
| `vault_slots` | Each account's vault key, wrapped in one or more key slots the server cannot open. No file data is stored anywhere in this database |
| `mfa_challenges`, `webauthn_ceremonies`, `email_codes` | Short-lived rows (minutes) between the steps of a sign-in, a passkey step and an email verification. Removed by the hourly cleanup |

## Things worth knowing about the schema

- `users.username` uses the table collation `utf8mb4_unicode_ci`, which ignores case and accents. `Resume` and `Résumé` are the same username. The API also normalizes names (Unicode NFKC, trimmed, lower-cased) before it stores or looks them up.
- `sessions` and `login_attempts` have an `install_id` column. It stays empty until install-key signing is added.
- Ids are UUIDs. The API reads and writes them as strings.
- Timestamps are `datetime(3)` and the application supplies them in UTC.

## Checks to run on the database server

```sql
SHOW GRANTS FOR 'etvg_api'@'<api-host>';
-- expect only SELECT, INSERT, UPDATE, DELETE on `etvaultguard`.*

SHOW VARIABLES LIKE 'have_ssl';
-- expect YES
```
