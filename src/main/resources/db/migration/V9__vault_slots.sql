-- ETVaultGuard schema, version 9.
-- Vault key slots. The vault itself is client side: files are encrypted on the person's computer and never
-- reach the server. All the server keeps per account is the vault key wrapped in one or more slots (docs/API.md,
-- section 11). It cannot read a slot: the wrapping key comes from the password, which the server never sees.
--
-- A slot is opaque here. The columns exist so the server can validate shapes and enforce rules, not to interpret
-- the wrapped bytes. `revision` is the same value on every row of an account (the number of changes to its set of
-- slots) and is what a client states as `expectedRevision` so two computers cannot silently overwrite each other.

CREATE TABLE `vault_slots` (
  `user_id` uuid NOT NULL,
  `slot_id` uuid NOT NULL,
  `slot_type` enum('PASSWORD','RECOVERY','DEVICE') NOT NULL,
  `slot_version` smallint(5) unsigned NOT NULL,
  `kdf_flags` smallint(5) unsigned NOT NULL DEFAULT 0,
  `key_version` int(10) unsigned NOT NULL,
  `wrapped` varbinary(512) NOT NULL,
  `revision` int(10) unsigned NOT NULL,
  `created_at` datetime(3) NOT NULL,
  PRIMARY KEY (`user_id`,`slot_id`),
  CONSTRAINT `fk_vault_slots_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
