-- ETVaultGuard schema, version 6.
-- Self-registration can create accounts that wait for an administrator's approval. Such an account
-- has the status PENDING: it cannot sign in (it is treated like a disabled one, with the same uniform
-- answer) until an admin sets it to ACTIVE.

ALTER TABLE `users`
  MODIFY `status` enum('ACTIVE','DISABLED','PENDING') NOT NULL DEFAULT 'ACTIVE';
