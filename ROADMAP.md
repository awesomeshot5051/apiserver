# Roadmap

Plans, not promises. Order and scope can change.

## Next

- **Vault storage API.** Endpoints for encrypted items. The server stores ciphertext only; keys are derived on the client
  and never sent.
- **Password manager API.** Entries stored as client-side encrypted blobs, with versioning for sync conflicts.
- **Key re-wrapping on password change.** Support for a client re-uploading re-wrapped key material together with a new
  password key.

## Later

- **Install-key request signing.** Bind sessions to an installation. The `install_id` columns already exist and are unused.
- **Password recovery** that does not weaken the model that the server cannot read user data.
- **Password reset by email.** The address, its verification and the mail service now exist. What is left is a reset that
  does not weaken the model that the server cannot read user data (anything the password protects has to be re-wrapped).
- **Audit views.** Read access to the login audit trail for administrators.
- **Metrics and structured health details** for operators.

## Not planned

- Any endpoint that accepts raw queries or procedure names.
- Server-side access to passwords or encryption keys.
