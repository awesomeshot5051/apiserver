package net.englandtechnologies.vaultapi.cli;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.auth.UserRepository;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.DefaultApplicationArguments;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Clock;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * {@code reset-login-scheme}: the rollback of an upgrade. It works while the v1 hash still exists and refuses, changing nothing,
 * once it does not.
 */
@Testcontainers(disabledWithoutDocker = true)
class ResetLoginSchemeCommandIT extends IntegrationTest {

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    @Autowired UserRepository users;
    @Autowired Clock clock;
    Api api;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        api.account("alice", "user");
    }

    private int run(String... args) {
        return new ResetLoginSchemeCommand(users, clock).run(new DefaultApplicationArguments(args));
    }

    private static String one(String sql) {
        return TestDatabase.query(sql).getFirst();
    }

    private static final String ANY_KEY = "UNHEX(REPEAT('11', 32))";

    @Test
    void anAccountThatWasOnlyUpgradedGoesBackToV1AndSignsInWithItsAuthKeyAgain() {
        TestDatabase.execute("UPDATE users SET auth_scheme = 'V2_PENDING', sig_public_key = " + ANY_KEY + " WHERE username = 'alice'");
        assertEquals(0, run("--username=alice"));
        assertEquals("V1", one("SELECT auth_scheme FROM users WHERE username = 'alice'"));
        assertEquals("1", one("SELECT COUNT(*) FROM users WHERE username = 'alice' AND sig_public_key IS NULL AND sig_key_id IS NULL AND v2_upgraded_at IS NULL"));
        assertEquals(200, api.status(api.loginResult("alice", Api.PASSWORD)));
    }

    @Test
    void anAccountInsideTheRetentionPeriodGoesBackToo() {
        TestDatabase.execute("UPDATE users SET auth_scheme = 'V2', sig_public_key = " + ANY_KEY + ", v2_upgraded_at = NOW(3) - INTERVAL 3 DAY WHERE username = 'alice'");
        assertEquals(401, api.status(api.loginResult("alice", Api.PASSWORD)), "refused before the rollback");
        assertEquals(0, run("--username=alice"));
        assertEquals(200, api.status(api.loginResult("alice", Api.PASSWORD)), "accepted after it");
    }

    @Test
    void anAccountWithoutItsV1HashCannotBePutBackAndNothingChanges() {
        TestDatabase.execute("UPDATE users SET auth_scheme = 'V2', sig_public_key = " + ANY_KEY + ", v2_upgraded_at = NOW(3) - INTERVAL 20 DAY, auth_hash = NULL WHERE username = 'alice'");
        String before = one("SELECT CONCAT_WS('|', auth_scheme, HEX(sig_public_key), v2_upgraded_at) FROM users WHERE username = 'alice'");
        assertEquals(1, run("--username=alice"));
        assertEquals(before, one("SELECT CONCAT_WS('|', auth_scheme, HEX(sig_public_key), v2_upgraded_at) FROM users WHERE username = 'alice'"));
    }

    @Test
    void anAccountAlreadyOnV1IsLeftAloneAndAskingForANameThatDoesNotExistOrNoNameFails() {
        assertEquals(0, run("--username=alice"), "already on v1: harmless");
        assertEquals("V1", one("SELECT auth_scheme FROM users WHERE username = 'alice'"));
        assertEquals(1, run("--username=nobody"));
        assertEquals(2, run());
        assertEquals(2, run("--username=a"));
    }
}
