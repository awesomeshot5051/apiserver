-- ETVaultGuard schema, version 4.
-- Support for user management, switch user, deletion requests and system configuration.
--
-- sessions.impersonator_id: set when a SuperAdmin used "switch user". The session then acts as the
--   target account, and the column records who really started it (the audit trail).
-- users.password_changed_at: when the password was last set (for password expiry).
-- messages: short notices for a user, for example "X has requested their account be deleted".
-- system_settings: key/value settings such as the password policy.

ALTER TABLE `sessions`
  ADD COLUMN `impersonator_id` uuid DEFAULT NULL,
  ADD KEY `ix_sessions_impersonator` (`impersonator_id`),
  ADD CONSTRAINT `fk_sessions_impersonator` FOREIGN KEY (`impersonator_id`) REFERENCES `users` (`id`) ON DELETE CASCADE;

ALTER TABLE `users`
  ADD COLUMN `password_changed_at` datetime(3) DEFAULT NULL;

CREATE TABLE `messages` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `recipient_id` uuid NOT NULL,
  `sender_id` uuid DEFAULT NULL,
  `body` varchar(1000) NOT NULL,
  `created_at` datetime(3) NOT NULL,
  `read_at` datetime(3) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `ix_messages_recipient_unread` (`recipient_id`, `read_at`),
  CONSTRAINT `fk_messages_recipient` FOREIGN KEY (`recipient_id`) REFERENCES `users` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_messages_sender` FOREIGN KEY (`sender_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `system_settings` (
  `setting_key` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `setting_value` varchar(255) NOT NULL,
  `updated_at` datetime(3) NOT NULL,
  `updated_by` uuid DEFAULT NULL,
  PRIMARY KEY (`setting_key`),
  CONSTRAINT `fk_system_settings_user` FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
