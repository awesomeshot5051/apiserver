# Roadmap

Plans, not promises. Order and scope can change.

## Shipped in 3.2.0

- **The v2 login, session binding to an install key, v2 registration, and a code for passkey-alone sign-in.** See section 12 of
  [docs/API.md](docs/API.md) and section 9 of [docs/DEPLOY.md](docs/DEPLOY.md). Not solved: a database thief can still guess a vault
  account's password offline against the key slot.
- **Passkey-only accounts can move to the v2 login.** `GET /v1/account/security` reports `loginScheme`, and a right v2 proof of the password
  finishes the move to `V2` (such an account can never make a v2 sign-in). See section 12.5 of [docs/API.md](docs/API.md).
- **Vault recovery slots.** The client now keeps a recovery key as a `RECOVERY` slot. No server change was needed.

## Shipped in 3.1.0

- **Vault key slots.** `vault_slots` table and endpoints to read and replace an account's slots, and a password change that carries the new
  password slot in the same request and transaction. The server stores no file contents: files stay on the client. See section 11 of
  [docs/API.md](docs/API.md).

## Next

- **Password reset (decided, not built).** The design is in the client repository's `docs/RECOVERY_AND_ACCOUNT_SECRET_PLAN.md`. Server work:
  schema V13 (`password_resets`), `POST /v2/auth/reset/begin`, `.../verify`, `.../from-session`, `GET .../slots` and `.../complete`
  (a reset signature of its own, all sessions revoked, only the password slot replaced, or the vault discarded only after a second
  factor or the delay and a verified local copy of the old slots), a 24 hour delay with notice mails for an account with no second
  factor (a successful sign-in with the current password cancels it), and a `reset-password` command that works like `create-user`,
  forces a change at the next sign-in, revokes every session, writes an audit row and never touches the vault slots.
- **Password manager API.** Entries stored as client-side encrypted blobs, with versioning for sync conflicts.

## Later

- **A user-held account secret** mixed into the vault key slot and the login key: what would make database-only guessing infeasible. The
  recovery slot it needs exists; the design is in the same plan, and it needs no new server endpoint.
- **OPAQUE authentication (with client 13.0).** A protocol served alongside the v2 login so the client, not the server, owns the stretching cost.
  It does not protect the key slot. Waiting on an audit or independent review of the current library line; see the client repository's
  `docs/OPAQUE.md`.
- **Tie a passkey-alone sign-in's poll token to the key that started it**, and show a code on both screens.
- **Audit views.** Read access to the login audit trail for administrators.
- **Metrics and structured health details** for operators.

## Not planned

- Any endpoint that accepts raw queries or procedure names.
- Server-side access to passwords or encryption keys.
- Storing or serving file contents. The server keeps only key slots.
