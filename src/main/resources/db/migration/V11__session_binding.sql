-- Session binding (docs/LOGIN_V2_PLAN.md, section 6). V10 is frozen, so this is its own step.
--
-- The thumbprint of the install key a sign-in was bound to is saved with the challenge that waits for the second factor, so the
-- second step can insist on the same key as the first. sessions.install_id already exists (V1) and now holds the thumbprint of
-- the key a session is bound to: 43 base64url characters, NULL for an unbound session.
ALTER TABLE `mfa_challenges`
  ADD COLUMN `install_id` varchar(64) DEFAULT NULL AFTER `source_ip`;
