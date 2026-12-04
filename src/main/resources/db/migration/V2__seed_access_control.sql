-- ETVaultGuard seed data, version 2.
-- Attribute definitions, the `user` and `admin` templates, and the allow policies.
-- Captured from the live database. Contains no user data.

INSERT INTO `attribute_definitions` VALUES
('can.access.manage','SUBJECT','BOOLEAN',0,'Grant and revoke attributes and templates'),
('can.account.change_password','SUBJECT','BOOLEAN',0,'Change own password'),
('can.account.change_username','SUBJECT','BOOLEAN',0,'Change own username'),
('can.files.manage','SUBJECT','BOOLEAN',0,'Manage vault files'),
('can.logs.view','SUBJECT','BOOLEAN',0,'View server logs and the audit trail'),
('can.password_manager.use','SUBJECT','BOOLEAN',0,'Use the password manager'),
('can.policies.manage','SUBJECT','BOOLEAN',0,'Create and edit policies'),
('can.settings.use','SUBJECT','BOOLEAN',0,'Open application settings'),
('can.styler.use','SUBJECT','BOOLEAN',0,'Use the theme and style manager'),
('can.system.configure','SUBJECT','BOOLEAN',0,'Change system configuration'),
('can.users.create','SUBJECT','BOOLEAN',0,'Create user accounts'),
('can.users.delete','SUBJECT','BOOLEAN',0,'Delete user accounts'),
('can.users.manage','SUBJECT','BOOLEAN',0,'Edit other users'),
('can.users.reset_password','SUBJECT','BOOLEAN',0,'Start a password reset for another user'),
('can.users.set_status','SUBJECT','BOOLEAN',0,'Enable or disable user accounts'),
('can.users.view_last_login','SUBJECT','BOOLEAN',0,'See other users last login time'),
('can.vault_location.manage','SUBJECT','BOOLEAN',0,'Change where the vault is stored');

INSERT INTO `attribute_templates` VALUES
(1,'user','Standard account'),
(2,'admin','Administrator');

INSERT INTO `template_attributes` VALUES
(2,'can.access.manage','true'),
(1,'can.account.change_password','true'),
(2,'can.account.change_password','true'),
(1,'can.account.change_username','true'),
(2,'can.account.change_username','true'),
(1,'can.files.manage','true'),
(2,'can.files.manage','true'),
(2,'can.logs.view','true'),
(1,'can.password_manager.use','true'),
(2,'can.password_manager.use','true'),
(2,'can.policies.manage','true'),
(1,'can.settings.use','true'),
(2,'can.settings.use','true'),
(1,'can.styler.use','true'),
(2,'can.styler.use','true'),
(2,'can.system.configure','true'),
(2,'can.users.create','true'),
(2,'can.users.delete','true'),
(2,'can.users.manage','true'),
(2,'can.users.reset_password','true'),
(2,'can.users.set_status','true'),
(2,'can.users.view_last_login','true'),
(1,'can.vault_location.manage','true'),
(2,'can.vault_location.manage','true');

INSERT INTO `policies` VALUES
(1,'allow account.change_username','Change own username','account.change_username','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(2,'allow account.change_password','Change own password','account.change_password','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(3,'allow styler.use','Use the theme and style manager','styler.use','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(4,'allow vault_location.manage','Change where the vault is stored','vault_location.manage','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(5,'allow files.manage','Manage vault files','files.manage','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(6,'allow password_manager.use','Use the password manager','password_manager.use','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(7,'allow settings.use','Open application settings','settings.use','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(8,'allow users.create','Create user accounts','users.create','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(9,'allow users.manage','Edit other users','users.manage','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(10,'allow users.delete','Delete user accounts','users.delete','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(11,'allow users.set_status','Enable or disable user accounts','users.set_status','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(12,'allow users.view_last_login','See other users last login time','users.view_last_login','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(13,'allow users.reset_password','Start a password reset for another user','users.reset_password','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(14,'allow logs.view','View server logs and the audit trail','logs.view','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(15,'allow system.configure','Change system configuration','system.configure','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(16,'allow access.manage','Grant and revoke attributes and templates','access.manage','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873'),
(17,'allow policies.manage','Create and edit policies','policies.manage','ALLOW',1,'2026-11-25 18:38:40.873','2026-11-25 18:38:40.873');

INSERT INTO `policy_conditions` VALUES
(1,16,'SUBJECT','can.access.manage','EQ','LITERAL','true'),
(2,2,'SUBJECT','can.account.change_password','EQ','LITERAL','true'),
(3,1,'SUBJECT','can.account.change_username','EQ','LITERAL','true'),
(4,5,'SUBJECT','can.files.manage','EQ','LITERAL','true'),
(5,14,'SUBJECT','can.logs.view','EQ','LITERAL','true'),
(6,6,'SUBJECT','can.password_manager.use','EQ','LITERAL','true'),
(7,17,'SUBJECT','can.policies.manage','EQ','LITERAL','true'),
(8,7,'SUBJECT','can.settings.use','EQ','LITERAL','true'),
(9,3,'SUBJECT','can.styler.use','EQ','LITERAL','true'),
(10,15,'SUBJECT','can.system.configure','EQ','LITERAL','true'),
(11,8,'SUBJECT','can.users.create','EQ','LITERAL','true'),
(12,10,'SUBJECT','can.users.delete','EQ','LITERAL','true'),
(13,9,'SUBJECT','can.users.manage','EQ','LITERAL','true'),
(14,13,'SUBJECT','can.users.reset_password','EQ','LITERAL','true'),
(15,11,'SUBJECT','can.users.set_status','EQ','LITERAL','true'),
(16,12,'SUBJECT','can.users.view_last_login','EQ','LITERAL','true'),
(17,4,'SUBJECT','can.vault_location.manage','EQ','LITERAL','true');

