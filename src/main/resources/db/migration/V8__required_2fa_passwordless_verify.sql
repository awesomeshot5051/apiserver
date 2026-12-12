-- ETVaultGuard schema, version 8.
-- * users.mfa_required: an administrator requires a second factor of this account.
-- * users.passkey_login: this account signs in with a passkey instead of the password (passwordless).
-- * status UNVERIFIED: a self-registered account waits for its email address to be confirmed with the mailed code.
-- * passkey sign-in without a username: the ceremony does not know the account until the passkey answers.

ALTER TABLE `users`
  ADD COLUMN `mfa_required` tinyint(1) NOT NULL DEFAULT 0,
  ADD COLUMN `passkey_login` tinyint(1) NOT NULL DEFAULT 0,
  MODIFY `status` enum('ACTIVE','DISABLED','PENDING','UNVERIFIED') NOT NULL DEFAULT 'ACTIVE';

ALTER TABLE `webauthn_ceremonies`
  MODIFY `purpose` enum('REGISTER','LOGIN','PASSKEY_LOGIN') NOT NULL,
  MODIFY `user_id` uuid DEFAULT NULL;
