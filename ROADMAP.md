# Roadmap

Plans, not promises. Order and scope can change.

## Next

- **Vault key slots (3.1.0).** `vault_slots` table and endpoints to read and replace an account's slots, and a password
  change that carries the new password slot in the same request and transaction. The server stores no file contents:
  files stay on the client. See section 11 of [docs/API.md](docs/API.md).
- **Password manager API.** Entries stored as client-side encrypted blobs, with versioning for sync conflicts.

## Later

- **Install-key request signing.** Bind sessions to an installation. The `install_id` columns already exist and are unused.
- **OPAQUE authentication (with client 13.0).** A separate `/v2` protocol served alongside v1, so the database holds nothing that can be
  guessed offline and the client, not the server, owns the stretching cost. Waiting on an audited Java library; see the client
  repository's `docs/OPAQUE.md`.
- **Password recovery** that does not weaken the model that the server cannot read user data.
- **Password reset by email.** The address, its verification and the mail service now exist. What is left is a reset that
  does not weaken the model that the server cannot read user data (anything the password protects has to be re-wrapped).
- **Audit views.** Read access to the login audit trail for administrators.
- **Metrics and structured health details** for operators.

## Not planned

- Any endpoint that accepts raw queries or procedure names.
- Server-side access to passwords or encryption keys.
- Storing or serving file contents. The server keeps only key slots.
