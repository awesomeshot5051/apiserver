package net.englandtechnologies.vaultapi;

import net.englandtechnologies.vaultapi.support.TestDatabase;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The schema migrations on both paths that matter: a brand new database, and the production path
 * where the tables already exist (created by hand, so Flyway baselines at version 2 and applies
 * only what is newer).
 */
@Testcontainers(disabledWithoutDocker = true)
class MigrationIT {

    private static String urlFor(String database) {
        return TestDatabase.rootUrl().replaceAll("/etvaultguard", "/" + database);
    }

    private static void createDatabase(String name) {
        TestDatabase.execute("DROP DATABASE IF EXISTS " + name, "CREATE DATABASE " + name + " CHARACTER SET utf8mb4");
    }

    private static Flyway flyway(String database, boolean production, String target) {
        var config = Flyway.configure()
                .dataSource(urlFor(database), "root", TestDatabase.rootPassword())
                .locations("classpath:db/migration")
                .cleanDisabled(true);
        if (production) {
            // The same settings as the migrate command.
            config.baselineOnMigrate(true).baselineVersion("2").validateOnMigrate(true);
        }
        if (target != null) {
            config.target(target);
        }
        return config.load();
    }

    private static String scalar(String database, String sql) {
        try (Connection c = DriverManager.getConnection(urlFor(database), "root", TestDatabase.rootPassword());
             Statement s = c.createStatement(); ResultSet rs = s.executeQuery(sql)) {
            rs.next();
            return rs.getString(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void anEmptyDatabaseGetsEveryMigrationAndTheSeedData() {
        createDatabase("fresh");
        MigrateResult result = flyway("fresh", false, null).migrate();
        assertTrue(result.success);
        assertEquals(12, result.migrationsExecuted);
        assertEquals("12", scalar("fresh", "SELECT MAX(CAST(version AS UNSIGNED)) FROM flyway_schema_history"));
        assertEquals("17", scalar("fresh", "SELECT COUNT(*) FROM attribute_definitions WHERE is_custom = 0"));
        assertEquals("17", scalar("fresh", "SELECT COUNT(*) FROM policies"));
        assertEquals("2", scalar("fresh", "SELECT COUNT(*) FROM attribute_templates"));
        assertEquals("17", scalar("fresh", "SELECT COUNT(*) FROM template_attributes WHERE template_id = 2"));
        assertEquals("7", scalar("fresh", "SELECT COUNT(*) FROM template_attributes WHERE template_id = 1"));
        for (String table : new String[]{"users", "sessions", "login_attempts", "system_owner", "messages", "system_settings", "vault_slots", "auth_exchanges"}) {
            assertEquals("1", scalar("fresh", "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='fresh' AND table_name='" + table + "'"), table);
        }
    }

    @Test
    void aProductionDatabaseThatAlreadyHasTheTablesIsBaselinedAtTwoAndOnlyGetsTheNewerMigrations() {
        createDatabase("prodlike");
        // Recreate how production looked: V1 and V2 applied by hand, no Flyway history.
        flyway("prodlike", false, "2").migrate();
        TestDatabase.execute("DROP TABLE prodlike.flyway_schema_history");

        MigrateResult result = flyway("prodlike", true, null).migrate();

        assertTrue(result.success);
        assertEquals(10, result.migrationsExecuted, "only V3 to V12 must run");
        assertEquals("2", scalar("prodlike", "SELECT version FROM flyway_schema_history WHERE type = 'BASELINE'"));
        assertEquals("12", scalar("prodlike", "SELECT MAX(CAST(version AS UNSIGNED)) FROM flyway_schema_history"));
        assertEquals("1", scalar("prodlike", "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema='prodlike' AND table_name='attribute_definitions' AND column_name='is_custom'"));
    }

    @Test
    void runningTheMigrationsAgainChangesNothing() {
        createDatabase("again");
        flyway("again", true, null).migrate();
        MigrateResult second = flyway("again", true, null).migrate();
        assertTrue(second.success);
        assertEquals(0, second.migrationsExecuted);
    }

    @Test
    void theStatusColumnAcceptsPendingAndNothingElse() {
        createDatabase("status");
        flyway("status", false, null).migrate();
        String insert = "INSERT INTO status.users (id, username, display_name, kdf_salt, kdf_iterations, kdf_memory_kib, kdf_parallelism, auth_hash, status, created_at, updated_at) "
                + "VALUES (UUID(), 'u%d', 'x', RANDOM_BYTES(16), 1, 8192, 1, 'x', '%s', NOW(), NOW())";
        TestDatabase.execute(String.format(insert, 1, "PENDING"), String.format(insert, 2, "ACTIVE"), String.format(insert, 3, "DISABLED"));
        assertEquals("3", scalar("status", "SELECT COUNT(*) FROM users"));
        try {
            TestDatabase.execute(String.format(insert, 4, "BANNED"));
            throw new AssertionError("an unknown status was accepted");
        } catch (IllegalStateException expected) {
            // refused, as required
        }
    }

    @Test
    void theDatabaseItselfRefusesASecondSuperAdmin() {
        createDatabase("owner");
        flyway("owner", false, null).migrate();
        TestDatabase.execute(
                "INSERT INTO owner.users (id, username, display_name, kdf_salt, kdf_iterations, kdf_memory_kib, kdf_parallelism, auth_hash, created_at, updated_at) "
                        + "VALUES (UUID(), 'a', 'a', RANDOM_BYTES(16), 1, 8192, 1, 'x', NOW(), NOW()), (UUID(), 'b', 'b', RANDOM_BYTES(16), 1, 8192, 1, 'x', NOW(), NOW())",
                "INSERT INTO owner.system_owner (singleton, user_id, created_at) SELECT 1, id, NOW() FROM owner.users WHERE username='a'");
        for (String sql : new String[]{
                "INSERT INTO owner.system_owner (singleton, user_id, created_at) SELECT 1, id, NOW() FROM owner.users WHERE username='b'",
                "INSERT INTO owner.system_owner (singleton, user_id, created_at) SELECT 2, id, NOW() FROM owner.users WHERE username='b'",
                "DELETE FROM owner.users WHERE username='a'"}) {
            try {
                TestDatabase.execute(sql);
                throw new AssertionError("the database accepted: " + sql);
            } catch (IllegalStateException expected) {
                // refused, as required
            }
        }
        assertEquals("1", scalar("owner", "SELECT COUNT(*) FROM system_owner"));
    }

    private static final String USER_INSERT = "INSERT INTO %1$s.users (id, username, display_name, kdf_salt, kdf_iterations, kdf_memory_kib, "
            + "kdf_parallelism, auth_hash, auth_scheme, sig_public_key, created_at, updated_at) "
            + "VALUES (UUID(), '%2$s', 'x', RANDOM_BYTES(16), 1, 8192, 1, %3$s, '%4$s', %5$s, NOW(), NOW())";

    private static boolean refused(String sql) {
        try {
            TestDatabase.execute(sql);
            return false;
        } catch (IllegalStateException expected) {
            return true;
        }
    }

    @Test
    void aV9DatabaseWithAccountsIsUpgradedToV10WithoutChangingThem() {
        createDatabase("v9rows");
        flyway("v9rows", false, "9").migrate();
        TestDatabase.execute(
                "INSERT INTO v9rows.users (id, username, display_name, kdf_salt, kdf_iterations, kdf_memory_kib, kdf_parallelism, auth_hash, created_at, updated_at) "
                        + "VALUES (UUID(), 'old1', 'Old One', RANDOM_BYTES(16), 3, 65536, 4, '$argon2id$stored-hash-one', NOW(), NOW()), "
                        + "(UUID(), 'old2', 'Old Two', RANDOM_BYTES(16), 3, 65536, 4, '$argon2id$stored-hash-two', NOW(), NOW())");
        String before = scalar("v9rows", "SELECT GROUP_CONCAT(CONCAT(username, ':', auth_hash, ':', HEX(kdf_salt)) ORDER BY username) FROM users");

        MigrateResult result = flyway("v9rows", false, "10").migrate();

        assertTrue(result.success);
        assertEquals(1, result.migrationsExecuted, "only V10 must run");
        assertEquals("2", scalar("v9rows", "SELECT COUNT(*) FROM users WHERE auth_scheme = 'V1'"), "every existing account stays on v1");
        assertEquals("2", scalar("v9rows", "SELECT COUNT(*) FROM users WHERE sig_public_key IS NULL AND sig_key_id IS NULL AND v2_upgraded_at IS NULL"));
        assertEquals(before, scalar("v9rows", "SELECT GROUP_CONCAT(CONCAT(username, ':', auth_hash, ':', HEX(kdf_salt)) ORDER BY username) FROM users"),
                "usernames, hashes and salts are untouched");
    }

    @Test
    void aV10DatabaseGetsTheSessionBindingColumnWithoutChangingAnyRow() {
        createDatabase("v10rows");
        flyway("v10rows", false, "10").migrate();
        TestDatabase.execute(
                String.format(USER_INSERT, "v10rows", "alice", "'hash'", "V1", "NULL"),
                "INSERT INTO v10rows.mfa_challenges (token_hash, user_id, source_ip, attempts, created_at, expires_at) "
                        + "SELECT RANDOM_BYTES(32), id, '10.0.0.1', 0, NOW(3), NOW(3) + INTERVAL 5 MINUTE FROM v10rows.users WHERE username = 'alice'");

        MigrateResult result = flyway("v10rows", false, "11").migrate();

        assertTrue(result.success);
        assertEquals(1, result.migrationsExecuted, "only V11 must run");
        assertEquals("1", scalar("v10rows", "SELECT COUNT(*) FROM mfa_challenges WHERE install_id IS NULL"), "an old challenge is unbound");
        assertEquals("1", scalar("v10rows", "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema='v10rows' "
                + "AND table_name='mfa_challenges' AND column_name='install_id' AND character_maximum_length=64"));
    }

    @Test
    void aV11DatabaseGetsThePasskeyCodeColumnsAndAnOldCeremonyHasNoCode() {
        createDatabase("v11rows");
        flyway("v11rows", false, "11").migrate();
        TestDatabase.execute("INSERT INTO v11rows.webauthn_ceremonies (id_hash, purpose, user_id, challenge_hash, request_json, status, created_at, expires_at) "
                + "VALUES (RANDOM_BYTES(32), 'PASSKEY_LOGIN', NULL, RANDOM_BYTES(32), '{}', 'PENDING', NOW(3), NOW(3) + INTERVAL 5 MINUTE)");

        MigrateResult result = flyway("v11rows", false, null).migrate();

        assertTrue(result.success);
        assertEquals(1, result.migrationsExecuted, "only V12 must run");
        assertEquals("1", scalar("v11rows", "SELECT COUNT(*) FROM webauthn_ceremonies WHERE user_code_hash IS NULL AND code_attempts = 0 AND code_verified = 0 AND request_ip IS NULL"),
                "an in-flight ceremony has no code and can no longer be approved");
        assertEquals("1", scalar("v11rows", "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema='v11rows' AND table_name='webauthn_ceremonies' "
                + "AND column_name='status' AND column_type LIKE '%CONFIRM%'"));
        assertEquals("1", scalar("v11rows", "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema='v11rows' AND table_name='auth_exchanges' "
                + "AND column_name='purpose' AND column_type LIKE '%REGISTER%'"), "a registration challenge can be stored");
    }

    @Test
    void theSchemeColumnsEnforceTheirOwnRules() {
        createDatabase("scheme");
        flyway("scheme", false, null).migrate();
        String key = "RANDOM_BYTES(32)";
        // Allowed: a v1 account with a hash, a pending account with hash and key, a v2 account whose hash was cleared.
        TestDatabase.execute(
                String.format(USER_INSERT, "scheme", "a", "'hash'", "V1", "NULL"),
                String.format(USER_INSERT, "scheme", "b", "'hash'", "V2_PENDING", key),
                String.format(USER_INSERT, "scheme", "c", "NULL", "V2", key));
        assertEquals("3", scalar("scheme", "SELECT COUNT(*) FROM users"));
        assertTrue(refused(String.format(USER_INSERT, "scheme", "d", "NULL", "V1", "NULL")), "a v1 account must keep its hash");
        assertTrue(refused(String.format(USER_INSERT, "scheme", "e", "'hash'", "V2_PENDING", "NULL")), "a pending account needs its key");
        assertTrue(refused(String.format(USER_INSERT, "scheme", "f", "'hash'", "V2", "NULL")), "a v2 account needs its key");
        assertTrue(refused(String.format(USER_INSERT, "scheme", "g", "'hash'", "V3", "NULL")), "an unknown scheme is refused");
        assertTrue(refused("UPDATE scheme.users SET auth_hash = NULL WHERE username = 'a'"), "clearing the hash of a v1 account is refused");
        assertTrue(refused("UPDATE scheme.users SET sig_public_key = NULL WHERE username = 'c'"), "removing the key of a v2 account is refused");
    }

    @Test
    void challengeRowsBelongToAnAccountOrToNobodyAndGoWithTheAccount() {
        createDatabase("exchanges");
        flyway("exchanges", false, null).migrate();
        TestDatabase.execute(String.format(USER_INSERT, "exchanges", "alice", "'hash'", "V1", "NULL"));
        String insert = "INSERT INTO exchanges.auth_exchanges (challenge_hash, purpose, username_hash, user_id, created_at, expires_at) "
                + "VALUES (RANDOM_BYTES(32), '%s', RANDOM_BYTES(32), %s, NOW(3), NOW(3) + INTERVAL 1 MINUTE)";
        String alice = "(SELECT id FROM exchanges.users WHERE username = 'alice')";
        TestDatabase.execute(String.format(insert, "LOGIN", alice), String.format(insert, "REAUTH", alice),
                String.format(insert, "UPGRADE", alice), String.format(insert, "LOGIN", "NULL"));
        assertEquals("4", scalar("exchanges", "SELECT COUNT(*) FROM auth_exchanges"));
        assertTrue(refused(String.format(insert, "OTHER", alice)), "an unknown purpose is refused");
        assertTrue(refused(String.format(insert, "LOGIN", "UUID()")), "a challenge for an account that does not exist is refused");

        TestDatabase.execute("DELETE FROM exchanges.users WHERE username = 'alice'");
        assertEquals("1", scalar("exchanges", "SELECT COUNT(*) FROM auth_exchanges"), "only the challenge of the removed account goes with it");
    }

    @Test
    void sessionsAreIndexedByInstallAndTheAuditTableKnowsBadChallenges() {
        createDatabase("audit");
        flyway("audit", false, null).migrate();
        assertEquals("1", scalar("audit", "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema='audit' AND table_name='sessions' AND index_name='ix_sessions_install' AND column_name='install_id'"));
        TestDatabase.execute("INSERT INTO audit.login_attempts (attempted_at, username_hash, outcome) VALUES (NOW(3), RANDOM_BYTES(32), 'BAD_CHALLENGE')");
        assertEquals("1", scalar("audit", "SELECT COUNT(*) FROM login_attempts WHERE outcome = 'BAD_CHALLENGE'"));
        assertTrue(refused("INSERT INTO audit.login_attempts (attempted_at, username_hash, outcome) VALUES (NOW(3), RANDOM_BYTES(32), 'NOT_AN_OUTCOME')"));
    }
}
