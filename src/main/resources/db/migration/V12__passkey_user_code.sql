-- A sign-in with a passkey alone is started by an app and approved in a web browser, which can be another device. To make the
-- approver confirm that they started it, the app shows a short code that must be typed at the approval step. Only a keyed hash
-- of the code is stored, together with how many wrong codes were tried, whether the right one was typed, and where the request
-- came from (shown to the approver as a network region, never as a full address).
--
-- The CONFIRM state is the step after the passkey was accepted and before the sign-in is released to the app: the approver sees
-- which account it is for and confirms.
--
-- V10 and V11 are not touched. Rows that exist when this runs are in-flight ceremonies (five minutes at most); one of them has no
-- code hash and can no longer be approved, so it simply has to be started again.
ALTER TABLE `webauthn_ceremonies`
  ADD COLUMN `user_code_hash` binary(32) DEFAULT NULL AFTER `challenge_hash`,
  ADD COLUMN `code_attempts` int(10) unsigned NOT NULL DEFAULT 0 AFTER `user_code_hash`,
  ADD COLUMN `code_verified` tinyint(1) NOT NULL DEFAULT 0 AFTER `code_attempts`,
  ADD COLUMN `request_ip` varchar(64) DEFAULT NULL AFTER `code_verified`,
  MODIFY `status` enum('PENDING','CONFIRM','DONE','FAILED') NOT NULL DEFAULT 'PENDING';

-- A new account can be created with the v2 login from the start: the key proves it is held with a signature over a challenge that was
-- handed out for this purpose (REGISTER). It is used for a name that has no account yet, so such a row has no user_id.
ALTER TABLE `auth_exchanges`
  MODIFY `purpose` enum('LOGIN','REAUTH','UPGRADE','REGISTER') NOT NULL;
