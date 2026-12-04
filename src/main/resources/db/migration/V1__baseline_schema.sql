-- ETVaultGuard schema, version 1 (baseline).
-- Captured from the live `etvaultguard` database with mariadb-dump --no-data, then put in
-- foreign key order. Requires MariaDB 10.7 or newer (native UUID type).
-- The production database already contains these tables, so Flyway baselines it at version 2
-- and never runs this file there. It exists so an empty database can be rebuilt from the repo.
-- No stored procedures. The API uses parameterized SQL only.

CREATE TABLE `users` (
  `id` uuid NOT NULL,
  `username` varchar(64) NOT NULL,
  `display_name` varchar(100) NOT NULL,
  `kdf_salt` binary(16) NOT NULL,
  `kdf_version` smallint(5) unsigned NOT NULL DEFAULT 1,
  `kdf_iterations` int(10) unsigned NOT NULL,
  `kdf_memory_kib` int(10) unsigned NOT NULL,
  `kdf_parallelism` smallint(5) unsigned NOT NULL,
  `auth_hash` varchar(255) NOT NULL,
  `status` enum('ACTIVE','DISABLED') NOT NULL DEFAULT 'ACTIVE',
  `must_change_password` tinyint(1) NOT NULL DEFAULT 0,
  `failed_attempts` int(10) unsigned NOT NULL DEFAULT 0,
  `failed_window_started_at` datetime(3) DEFAULT NULL,
  `lockout_count` int(10) unsigned NOT NULL DEFAULT 0,
  `locked_until` datetime(3) DEFAULT NULL,
  `last_login_at` datetime(3) DEFAULT NULL,
  `created_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  `updated_at` datetime(3) NOT NULL DEFAULT current_timestamp(3) ON UPDATE current_timestamp(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_users_username` (`username`),
  CONSTRAINT `ck_users_kdf` CHECK (`kdf_iterations` > 0 and `kdf_memory_kib` > 0 and `kdf_parallelism` > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `attribute_definitions` (
  `attr_key` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `applies_to` enum('SUBJECT','RESOURCE','ENVIRONMENT') NOT NULL,
  `value_type` enum('BOOLEAN','INTEGER','STRING') NOT NULL,
  `multi_valued` tinyint(1) NOT NULL DEFAULT 0,
  `description` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`attr_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `attribute_templates` (
  `id` int(10) unsigned NOT NULL AUTO_INCREMENT,
  `name` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `description` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_attribute_templates_name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `policies` (
  `id` int(10) unsigned NOT NULL AUTO_INCREMENT,
  `name` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `description` varchar(255) DEFAULT NULL,
  `action` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `effect` enum('ALLOW','DENY') NOT NULL,
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `created_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  `updated_at` datetime(3) NOT NULL DEFAULT current_timestamp(3) ON UPDATE current_timestamp(3),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_policies_name` (`name`),
  KEY `ix_policies_action` (`action`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `policy_conditions` (
  `id` int(10) unsigned NOT NULL AUTO_INCREMENT,
  `policy_id` int(10) unsigned NOT NULL,
  `scope` enum('SUBJECT','RESOURCE','ENVIRONMENT') NOT NULL,
  `attr_key` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `operator` enum('EQ','NEQ','IN','GTE','LTE','EXISTS') NOT NULL,
  `value_kind` enum('LITERAL','SUBJECT_ATTR','RESOURCE_ATTR') NOT NULL DEFAULT 'LITERAL',
  `attr_value` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `ix_policy_conditions_policy` (`policy_id`),
  KEY `ix_policy_conditions_key` (`attr_key`),
  CONSTRAINT `fk_policy_conditions_key` FOREIGN KEY (`attr_key`) REFERENCES `attribute_definitions` (`attr_key`) ON UPDATE CASCADE,
  CONSTRAINT `fk_policy_conditions_policy` FOREIGN KEY (`policy_id`) REFERENCES `policies` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `resource_attributes` (
  `resource_type` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `resource_id` uuid NOT NULL,
  `attr_key` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `attr_value` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  PRIMARY KEY (`resource_type`,`resource_id`,`attr_key`,`attr_value`),
  KEY `ix_resource_attributes_key` (`attr_key`),
  CONSTRAINT `fk_resource_attributes_key` FOREIGN KEY (`attr_key`) REFERENCES `attribute_definitions` (`attr_key`) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `sessions` (
  `token_hash` binary(32) NOT NULL,
  `user_id` uuid NOT NULL,
  `created_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  `last_seen_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  `idle_expires_at` datetime(3) NOT NULL,
  `absolute_expires_at` datetime(3) NOT NULL,
  `revoked_at` datetime(3) DEFAULT NULL,
  `source_ip` varchar(45) DEFAULT NULL,
  `install_id` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`token_hash`),
  KEY `ix_sessions_user` (`user_id`),
  KEY `ix_sessions_idle_expiry` (`idle_expires_at`),
  KEY `ix_sessions_absolute_expiry` (`absolute_expires_at`),
  CONSTRAINT `fk_sessions_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `login_attempts` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `attempted_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  `username_hash` binary(32) NOT NULL,
  `user_id` uuid DEFAULT NULL,
  `source_ip` varchar(45) DEFAULT NULL,
  `install_id` varchar(64) DEFAULT NULL,
  `outcome` enum('SUCCESS','BAD_CREDENTIALS','UNKNOWN_USER','DISABLED','LOCKED','RATE_LIMITED') NOT NULL,
  PRIMARY KEY (`id`),
  KEY `ix_login_attempts_user_hash_time` (`username_hash`,`attempted_at`),
  KEY `ix_login_attempts_ip_time` (`source_ip`,`attempted_at`),
  KEY `ix_login_attempts_time` (`attempted_at`),
  KEY `fk_login_attempts_user` (`user_id`),
  CONSTRAINT `fk_login_attempts_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `template_attributes` (
  `template_id` int(10) unsigned NOT NULL,
  `attr_key` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `attr_value` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  PRIMARY KEY (`template_id`,`attr_key`,`attr_value`),
  KEY `ix_template_attributes_key` (`attr_key`),
  CONSTRAINT `fk_template_attributes_key` FOREIGN KEY (`attr_key`) REFERENCES `attribute_definitions` (`attr_key`) ON UPDATE CASCADE,
  CONSTRAINT `fk_template_attributes_template` FOREIGN KEY (`template_id`) REFERENCES `attribute_templates` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `user_attributes` (
  `user_id` uuid NOT NULL,
  `attr_key` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `attr_value` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `granted_by` uuid DEFAULT NULL,
  `granted_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  PRIMARY KEY (`user_id`,`attr_key`,`attr_value`),
  KEY `ix_user_attributes_key` (`attr_key`),
  KEY `ix_user_attributes_granted_by` (`granted_by`),
  CONSTRAINT `fk_user_attributes_granted_by` FOREIGN KEY (`granted_by`) REFERENCES `users` (`id`) ON DELETE SET NULL,
  CONSTRAINT `fk_user_attributes_key` FOREIGN KEY (`attr_key`) REFERENCES `attribute_definitions` (`attr_key`) ON UPDATE CASCADE,
  CONSTRAINT `fk_user_attributes_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `user_templates` (
  `user_id` uuid NOT NULL,
  `template_id` int(10) unsigned NOT NULL,
  `granted_by` uuid DEFAULT NULL,
  `granted_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  PRIMARY KEY (`user_id`,`template_id`),
  KEY `ix_user_templates_template` (`template_id`),
  KEY `ix_user_templates_granted_by` (`granted_by`),
  CONSTRAINT `fk_user_templates_granted_by` FOREIGN KEY (`granted_by`) REFERENCES `users` (`id`) ON DELETE SET NULL,
  CONSTRAINT `fk_user_templates_template` FOREIGN KEY (`template_id`) REFERENCES `attribute_templates` (`id`),
  CONSTRAINT `fk_user_templates_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

