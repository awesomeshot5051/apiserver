-- ETVaultGuard schema, version 5.
-- attribute_definitions.is_custom marks permissions that the SuperAdmin created in the client.
-- The built-in ones (seeded in V2) stay 0 and can never be deleted through the API.

ALTER TABLE `attribute_definitions`
  ADD COLUMN `is_custom` tinyint(1) NOT NULL DEFAULT 0;
