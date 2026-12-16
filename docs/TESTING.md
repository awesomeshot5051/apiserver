# Testing the API server

Run everything: `./gradlew test`. Docker must be running for the integration tests (they start a real
MariaDB 12 with Testcontainers); without Docker those are skipped and the unit tests still run.
HTML report: `build/reports/tests/test/index.html`.

## Layers

| Kind | Needs | Classes | What it proves |
|---|---|---|---|
| Unit | nothing | `VaultSlotRulesTest`, `ClientKeyDerivationTest`, `KdfParamsTest`, `UsernameNormalizerTest`, `SlidingWindowLimiterTest`, `ServerHasherTest`, `ClientIpResolverTest`, `PolicyEngineTest`, `PasswordPolicyValidationTest` | Pure rules: the key derivation matches the protocol's three test vectors, usernames cannot imitate each other, limits slide, a forged address header is ignored, the policy engine's ALLOW/DENY rules. |
| Integration | Docker | `AuthIT`, `AccountsIT`, `AdminIT`, `ProxyIT`, `RateLimitIT`, `MigrationIT`, `VaultIT`, `VaultSyncIT` | The real application (filters, controllers, services, SQL) against the real database, driven through MockMvc the way a client drives it: prelogin, derive the key, login, then call endpoints with the token. |

The database account used by the integration tests can only SELECT, INSERT, UPDATE and DELETE, like
the production service account, so a query that needs more privilege fails here instead of in production.

## What the integration tests cover

- `AuthIT`: sign-in, every failure looking identical, lockout, hashed tokens, keepalive/logout, headers, uniform error bodies, size limit.
- `AccountsIT`: creating users (who may create whom, weak parameters refused, SuperAdmin never creatable), change password (old key proven, other sessions revoked, lockout through a session), rename.
- `AdminIT`: user list/update/delete rules, access control (including taking a permission from one user and changing an admin's permissions), custom permission sets (create, edit, assign, delete, reserved names), custom permissions (create, grant, delete, built-ins protected), password policy, switch user, deletion requests and messages. One test per rule.
- `RegistrationIT` (and two small rate limit classes): self-registration is closed by default, only the SuperAdmin switches it, it only ever makes a standard user (a role in the request is ignored), approval mode keeps the account from signing in and tells the admins, reserved and duplicate names, the waiting cap, per-address and total limits.
- `VaultIT`: slots read back exactly as stored, revision 0 for a new account, replacing needs the password (a wrong one stores nothing and counts as a failed login), a stale revision is `409` and changes nothing, the shape rules (count, one PASSWORD slot, one key version, sizes), the key version stays or rises by one, accounts never see each other's slots, switched-user sessions are refused, deleting an account deletes its slots, and the password change with a slot: stored together, a recovery slot survives, missing or stale or wrong-kind slots leave the old password working, an account without a vault changes its password as before.
- `VaultSyncIT`: switching `vault.sync.enabled` on does not make sync available, and there are no file endpoints.
- `ProxyIT`: the Cloudflare tunnel address handling, trusted and untrusted.
- `RateLimitIT`: refusals, wait time, one audit row per burst, separate buckets.
- The login v2 classes (`LoginV2IT`, `ReauthV2IT`, `UpgradeIT`, `RegisterV2IT`, `SessionBinding*IT`, `BindingOffIT`, `V1LoginOffIT`, the limit and timing classes), `DpopProofParserTest` (a fuzz test among them), `ClientBuiltProofsTest` (the real parser and decoder accept what the client builds; set `ETVG_CLIENT_PROOFS` to the client's `vault-core/build/client-proofs.txt` to run its 300-proof corpus), `ProofFailureLimitIT`, `DpopProofCostTest` (prints what a refused proof costs), `PasskeyBindingIT`, `PasswordlessApprovalIT`, `PasswordlessAddressLimitIT` (the approval code, its limits, and the confirmation step), `AdminNameRoutesIT`, `V2AccountCreationIT`, `PasskeyAccountUpgradeIT` (a passkey-only account upgrades from a session, cannot make a v2 sign-in, and a right v2 proof of the password makes it `V2` once; the security status says which scheme it is on).
- `MigrationIT`: a new database (twelve migrations), the production path (baseline at 2, then only newer migrations), re-running, and the database itself refusing a second SuperAdmin.

## Writing a test

- Extend `IntegrationTest` (it wires the application, cleans the database before every test, and applies `application-it.yaml`: cheap Argon2, high limits). Override single settings with `@TestPropertySource`.
- Seed accounts with `Api.account(...)` / `Api.superAdmin(...)` (straight into the database) and call the API with `Api.post/get/...`. Use `TestDatabase.query(...)` to check what ended up in the database.
- The rate limiter keeps its state for the life of the application context. A test that depends on a limit uses its own client address: `api.from(Api.freshAddress())`.
- Test certificates are created at run time (`TestTls`). Never commit one.

## When a test fails after you changed a rule on purpose

Change the test in the same commit and say why. A rule that "just changed" without a test change is how
security rules get lost.
