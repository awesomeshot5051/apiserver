package net.englandtechnologies.vaultapi.cli;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ClientKeyDerivation;
import net.englandtechnologies.vaultapi.auth.KdfParams;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.auth.UserRepository;
import net.englandtechnologies.vaultapi.config.LoginV2Settings;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.LocalDateTime;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * What the create-user and create-superadmin commands store when they create a v2 account: the public key the password gives on the
 * server host, no auth hash, scheme V2. (The commands themselves need an interactive terminal for the password, so their storage and
 * their choice of scheme are tested here directly.)
 */
@Testcontainers(disabledWithoutDocker = true)
class V2AccountCreationIT extends IntegrationTest {

    private static final KdfParams CHEAP = new KdfParams(1, 1, 8192, 1);

    @Autowired AccountRepository accounts;
    @Autowired UserRepository users;
    @Autowired ServerHasher hasher;
    @Autowired LoginV2Settings loginSettings;

    private static byte[] vectorSalt() {
        byte[] salt = new byte[16];
        for (int i = 0; i < 16; i++) {
            salt[i] = (byte) i;
        }
        return salt;
    }

    @Test
    void thePublicKeyTheServerHostDerivesIsTheOneTheIndependentPythonScriptDerived() {
        // "correct horse battery staple", salt 00..0f, t=1 m=8192 p=1: verify_login_v2.py (OpenSSL, libargon2) derived this key.
        byte[] key = ClientKeyDerivation.deriveSignPublicKey("correct horse battery staple".toCharArray(), vectorSalt(), CHEAP);
        assertEquals("bcb407d09bcfb6eb3c139750d24c7b1ed1ce7c3134043826a879aa9efa6106b6", HexFormat.of().formatHex(key));
    }

    @Test
    void aV2UserFromTheCommandHasAKeyAndNoHash() {
        byte[] key = ClientKeyDerivation.deriveSignPublicKey("a long enough password".toCharArray(), vectorSalt(), CHEAP);
        users.createUser("11111111-2222-3333-4444-555555555555", "cliuser", "Cli User", vectorSalt(), CHEAP, null, key, "user", LocalDateTime.now());
        assertEquals("V2", TestDatabase.query("SELECT auth_scheme FROM users WHERE username = 'cliuser'").getFirst());
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM users WHERE username = 'cliuser' AND auth_hash IS NULL AND sig_public_key = UNHEX('"
                + HexFormat.of().formatHex(key) + "') AND v2_upgraded_at IS NOT NULL").getFirst());
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM user_templates ut JOIN users u ON u.id = ut.user_id WHERE u.username = 'cliuser'").getFirst());
    }

    @Test
    void aV1UserFromTheCommandIsUnchanged() {
        users.createUser("22222222-2222-3333-4444-555555555555", "olduser", "Old User", vectorSalt(), CHEAP, "$argon2id$hash", "user", LocalDateTime.now());
        assertEquals("V1", TestDatabase.query("SELECT auth_scheme FROM users WHERE username = 'olduser'").getFirst());
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM users WHERE username = 'olduser' AND auth_hash IS NOT NULL AND sig_public_key IS NULL").getFirst());
    }

    @Test
    void anAccountMustHaveExactlyOneKindOfCredential() {
        assertThrows(IllegalArgumentException.class, () -> users.createUser("33333333-2222-3333-4444-555555555555", "neither", "N", vectorSalt(), CHEAP,
                null, null, "user", LocalDateTime.now()));
        assertThrows(IllegalArgumentException.class, () -> users.createUser("44444444-2222-3333-4444-555555555555", "both", "B", vectorSalt(), CHEAP,
                "$argon2id$hash", new byte[32], "user", LocalDateTime.now()));
    }

    @Test
    void theSuperAdminCanBeCreatedOnV2() {
        byte[] key = ClientKeyDerivation.deriveSignPublicKey("a long enough password".toCharArray(), vectorSalt(), CHEAP);
        accounts.createSuperAdmin(AccountRepository.NewAccount.v2("55555555-2222-3333-4444-555555555555", "owner", "Owner", vectorSalt(), CHEAP, key,
                "ACTIVE", false, null), LocalDateTime.now());
        assertEquals("V2", TestDatabase.query("SELECT auth_scheme FROM users WHERE username = 'owner'").getFirst());
        assertEquals("1", TestDatabase.query("SELECT COUNT(*) FROM system_owner").getFirst());
    }

    @Test
    void theCommandsChooseV2WhenTheServerServesItAndAnExplicitChoiceWins() {
        assertEquals(loginSettings.active(), Scheme.choose(null, loginSettings));
        assertEquals(Boolean.TRUE, Scheme.choose("v2", loginSettings));
        assertEquals(Boolean.TRUE, Scheme.choose("V2", loginSettings));
        assertEquals(Boolean.FALSE, Scheme.choose("v1", loginSettings));
        assertNull(Scheme.choose("v3", loginSettings));
        assertNull(Scheme.choose("", loginSettings));
    }
}
