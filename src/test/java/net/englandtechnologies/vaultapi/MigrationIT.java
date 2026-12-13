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
        assertEquals(9, result.migrationsExecuted);
        assertEquals("9", scalar("fresh", "SELECT MAX(CAST(version AS UNSIGNED)) FROM flyway_schema_history"));
        assertEquals("17", scalar("fresh", "SELECT COUNT(*) FROM attribute_definitions WHERE is_custom = 0"));
        assertEquals("17", scalar("fresh", "SELECT COUNT(*) FROM policies"));
        assertEquals("2", scalar("fresh", "SELECT COUNT(*) FROM attribute_templates"));
        assertEquals("17", scalar("fresh", "SELECT COUNT(*) FROM template_attributes WHERE template_id = 2"));
        assertEquals("7", scalar("fresh", "SELECT COUNT(*) FROM template_attributes WHERE template_id = 1"));
        for (String table : new String[]{"users", "sessions", "login_attempts", "system_owner", "messages", "system_settings", "vault_slots"}) {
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
        assertEquals(7, result.migrationsExecuted, "only V3 to V9 must run");
        assertEquals("2", scalar("prodlike", "SELECT version FROM flyway_schema_history WHERE type = 'BASELINE'"));
        assertEquals("9", scalar("prodlike", "SELECT MAX(CAST(version AS UNSIGNED)) FROM flyway_schema_history"));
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
}
