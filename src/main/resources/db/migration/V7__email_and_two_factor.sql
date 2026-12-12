-- ETVaultGuard schema, version 7.
-- Email addresses (for verification now and password reset later) and second factors: an authenticator
-- app (TOTP), one-time recovery codes and passkeys (WebAuthn). Nothing here changes how the password is
-- handled: the password is still never sent, and a second factor is asked for only after the key is right.

ALTER TABLE `users`
  ADD COLUMN `email` varchar(254) DEFAULT NULL,
  ADD COLUMN `email_verified_at` datetime(3) DEFAULT NULL,
  ADD UNIQUE KEY `uq_users_email` (`email`);

ALTER TABLE `login_attempts`
  MODIFY `outcome` enum('SUCCESS','BAD_CREDENTIALS','UNKNOWN_USER','DISABLED','LOCKED','RATE_LIMITED','MFA_FAILED') NOT NULL;

-- One authenticator app per account. The secret is stored encrypted (AES-GCM, key derived from the
-- server secret), because the server must be able to compute the codes. It is unusable until confirmed.
CREATE TABLE `user_totp` (
  `user_id` uuid NOT NULL,
  `secret_enc` varbinary(128) NOT NULL,
  `confirmed_at` datetime(3) DEFAULT NULL,
  `last_step` bigint(20) NOT NULL DEFAULT 0,
  `created_at` datetime(3) NOT NULL,
  PRIMARY KEY (`user_id`),
  CONSTRAINT `fk_user_totp_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Only a keyed hash of each code is stored. A code works once.
CREATE TABLE `recovery_codes` (
  `user_id` uuid NOT NULL,
  `code_hash` binary(32) NOT NULL,
  `used_at` datetime(3) DEFAULT NULL,
  `created_at` datetime(3) NOT NULL,
  PRIMARY KEY (`user_id`,`code_hash`),
  CONSTRAINT `fk_recovery_codes_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `passkeys` (
  `id` uuid NOT NULL,
  `user_id` uuid NOT NULL,
  `credential_id` varbinary(1024) NOT NULL,
  `user_handle` varbinary(64) NOT NULL,
  `public_key` varbinary(2048) NOT NULL,
  `sign_count` bigint(20) NOT NULL DEFAULT 0,
  `name` varchar(64) NOT NULL,
  `created_at` datetime(3) NOT NULL,
  `last_used_at` datetime(3) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_passkeys_credential` (`credential_id`),
  KEY `ix_passkeys_user` (`user_id`),
  KEY `ix_passkeys_handle` (`user_handle`),
  CONSTRAINT `fk_passkeys_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Between "the password was right" and "the second factor was right". Only the SHA-256 of the token is stored.
CREATE TABLE `mfa_challenges` (
  `token_hash` binary(32) NOT NULL,
  `user_id` uuid NOT NULL,
  `source_ip` varchar(45) DEFAULT NULL,
  `attempts` int(10) unsigned NOT NULL DEFAULT 0,
  `created_at` datetime(3) NOT NULL,
  `expires_at` datetime(3) NOT NULL,
  PRIMARY KEY (`token_hash`),
  KEY `ix_mfa_challenges_expiry` (`expires_at`),
  KEY `ix_mfa_challenges_user` (`user_id`),
  CONSTRAINT `fk_mfa_challenges_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- A passkey step is done in the person's web browser (the desktop app cannot talk to the platform's passkey
-- store). The address the browser opens carries a random id; only its SHA-256 is stored here. The id is
-- single use and short lived. For a sign-in, the session token is handed to the app (which holds the MFA
-- token), never to the browser.
CREATE TABLE `webauthn_ceremonies` (
  `id_hash` binary(32) NOT NULL,
  `purpose` enum('REGISTER','LOGIN') NOT NULL,
  `user_id` uuid NOT NULL,
  `challenge_hash` binary(32) DEFAULT NULL,
  `request_json` text NOT NULL,
  `passkey_name` varchar(64) DEFAULT NULL,
  `status` enum('PENDING','DONE','FAILED') NOT NULL DEFAULT 'PENDING',
  `passkey_id` uuid DEFAULT NULL,
  `created_at` datetime(3) NOT NULL,
  `expires_at` datetime(3) NOT NULL,
  PRIMARY KEY (`id_hash`),
  KEY `ix_webauthn_ceremonies_expiry` (`expires_at`),
  KEY `ix_webauthn_ceremonies_user` (`user_id`),
  CONSTRAINT `fk_webauthn_ceremonies_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- A six digit code mailed to the address, to prove it is the person's. Only a keyed hash is stored.
CREATE TABLE `email_codes` (
  `user_id` uuid NOT NULL,
  `email` varchar(254) NOT NULL,
  `code_hash` binary(32) NOT NULL,
  `attempts` int(10) unsigned NOT NULL DEFAULT 0,
  `sent_at` datetime(3) NOT NULL,
  `expires_at` datetime(3) NOT NULL,
  PRIMARY KEY (`user_id`),
  CONSTRAINT `fk_email_codes_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
