-- ETVaultGuard schema, version 3.
-- Adds the table that records the one SuperAdmin.
--
-- system_owner holds at most ONE row. The primary key is the constant 1 and a check constraint
-- forbids any other value, so the database itself guarantees "exactly one SuperAdmin" even if
-- two requests arrive at the same time. A SuperAdmin is an ordinary account that has the `admin`
-- template plus a row here. The FK is RESTRICT, so the account cannot be deleted while it is the
-- owner. The row is created only by the server's `create-superadmin` command.

CREATE TABLE `system_owner` (
  `singleton` tinyint(3) unsigned NOT NULL DEFAULT 1,
  `user_id` uuid NOT NULL,
  `created_at` datetime(3) NOT NULL,
  PRIMARY KEY (`singleton`),
  UNIQUE KEY `uq_system_owner_user` (`user_id`),
  CONSTRAINT `ck_system_owner_singleton` CHECK (`singleton` = 1),
  CONSTRAINT `fk_system_owner_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
