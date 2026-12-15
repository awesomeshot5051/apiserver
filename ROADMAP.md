# Roadmap

Plans, not promises. Order and scope can change.

## Shipped in 3.2.0

- **The v2 login, session binding to an install key, v2 registration, and a code for passkey-alone sign-in.** See section 12 of
  [docs/API.md](docs/API.md) and section 9 of [docs/DEPLOY.md](docs/DEPLOY.md). Not solved: a database thief can still guess a vault
  account's password offline against the key slot.

## Next

- **Vault key slots (3.1.0).** `vault_slots` table and endpoints to read and replace an account's slots, and a password
  change that carries the new password slot in the same request and transaction. The server stores no file contents:
  files stay on the client. See section 11 of [docs/API.md](docs/API.md).
- **Password manager API.** Entries stored as client-side encrypted blobs, with versioning for sync conflicts.

## Later

- **A user-held account secret** mixed into the vault key slot: what would make database-only guessing infeasible. Needs the recovery slot.
- **OPAQUE authentication (with client 13.0).** A protocol served alongside the v2 login so the client, not the server, owns the stretching cost.
  It does not protect the key slot. Waiting on an audit or independent review of the current library line; see the client repository's
  `docs/OPAQUE.md`.
- **Tie a passkey-alone sign-in's poll token to the key that started it**, and show a code on both screens.
- **Password recovery** that does not weaken the model that the server cannot read user data.
- **Password reset by email.** The address, its verification and the mail service now exist. What is left is a reset that
  does not weaken the model that the server cannot read user data (anything the password protects has to be re-wrapped).
- **Audit views.** Read access to the login audit trail for administrators.
- **Metrics and structured health details** for operators.

## Not planned

- Any endpoint that accepts raw queries or procedure names.
- Server-side access to passwords or encryption keys.
- Storing or serving file contents. The server keeps only key slots.
