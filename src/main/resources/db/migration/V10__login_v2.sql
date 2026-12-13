-- ETVaultGuard schema, version 10.
-- Login v2 (docs/LOGIN_V2_PLAN.md, phase I): an Ed25519 challenge-response login next to the v1 login, and the
-- tables it needs. Nothing here changes an existing row: every account starts on scheme V1 and keeps working.
--
--   auth_scheme     V1          the account signs in with the v1 authKey (auth_hash is required)
--                   V2_PENDING  a v2 public key is registered, v1 still works until the first v2 login
--                   V2          the first v2 login happened; v1 is refused. auth_hash is kept for the
--                               rollback window and cleared by the cleanup task afterwards
--   sig_public_key  the raw 32 byte Ed25519 public key, stored in the clear. It is a password verifier that can be
--                   guessed offline, like the vault key slot, so no document may claim database-only protection.
--   sig_key_id      reserved and NULL: lets the key be sealed under a server secret later without another migration
--   v2_upgraded_at  when the account became V2 (the first successful v2 login). Starts the rollback window.

ALTER TABLE `users`
  MODIFY `auth_hash` varchar(255) DEFAULT NULL,
  ADD COLUMN `auth_scheme` enum('V1','V2_PENDING','V2') NOT NULL DEFAULT 'V1' AFTER `auth_hash`,
  ADD COLUMN `sig_public_key` binary(32) DEFAULT NULL AFTER `auth_scheme`,
  ADD COLUMN `sig_key_id` smallint(5) unsigned DEFAULT NULL AFTER `sig_public_key`,
  ADD COLUMN `v2_upgraded_at` datetime(3) DEFAULT NULL AFTER `sig_key_id`,
  ADD CONSTRAINT `ck_users_v1_has_hash` CHECK (`auth_scheme` <> 'V1' OR `auth_hash` IS NOT NULL),
  ADD CONSTRAINT `ck_users_v2_has_key` CHECK (`auth_scheme` = 'V1' OR `sig_public_key` IS NOT NULL);

-- One row per challenge handed out by the v2 endpoints. Only the SHA-256 of the challenge is stored. A row is used
-- once (consumed_at) and lives a minute. user_id is NULL for a name that does not exist, so unknown names cost the
-- same as real ones. state is reserved for protocols that keep server state between messages.
CREATE TABLE `auth_exchanges` (
  `challenge_hash` binary(32) NOT NULL,
  `purpose` enum('LOGIN','REAUTH','UPGRADE') NOT NULL,
  `username_hash` binary(32) NOT NULL,
  `user_id` uuid DEFAULT NULL,
  `state` varbinary(512) DEFAULT NULL,
  `created_at` datetime(3) NOT NULL,
  `expires_at` datetime(3) NOT NULL,
  `consumed_at` datetime(3) DEFAULT NULL,
  PRIMARY KEY (`challenge_hash`),
  KEY `ix_auth_exchanges_expiry` (`expires_at`),
  KEY `ix_auth_exchanges_user` (`user_id`),
  CONSTRAINT `fk_auth_exchanges_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- install_id holds the base64url SHA-256 thumbprint (43 characters) of the key a session is bound to. Not written yet.
ALTER TABLE `sessions` ADD KEY `ix_sessions_install` (`install_id`);

-- BAD_CHALLENGE: a v2 login whose challenge was unknown, used, expired or meant for another purpose or name.
-- SCHEME_MISMATCH: a v2 login for an account that has no v2 key yet. It is not a wrong password and is not counted.
ALTER TABLE `login_attempts`
  MODIFY `outcome` enum('SUCCESS','BAD_CREDENTIALS','UNKNOWN_USER','DISABLED','LOCKED','RATE_LIMITED','MFA_FAILED','BAD_CHALLENGE','SCHEME_MISMATCH') NOT NULL;
