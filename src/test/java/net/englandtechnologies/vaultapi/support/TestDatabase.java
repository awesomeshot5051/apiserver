package net.englandtechnologies.vaultapi.support;

import org.flywaydb.core.Flyway;
import org.testcontainers.mariadb.MariaDBContainer;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * One real MariaDB for every integration test (started once, reused). The schema is created by the
 * real migrations, and the application connects as an account that, like production's
 * {@code etvg_api}, may only SELECT, INSERT, UPDATE and DELETE.
 */
public final class TestDatabase {

    public static final String APP_USER = "etvg_api";
    public static final String APP_PASSWORD = "app-test-password";

    private static MariaDBContainer container;

    private TestDatabase() {
    }

    public static synchronized void start() {
        if (container != null) {
            return;
        }
        container = new MariaDBContainer("mariadb:12.3.4").withDatabaseName("etvaultguard");
        container.start();
        Flyway.configure()
                .dataSource(container.getJdbcUrl(), "root", container.getPassword())
                .locations("classpath:db/migration")
                .load()
                .migrate();
        execute("CREATE USER '" + APP_USER + "'@'%' IDENTIFIED BY '" + APP_PASSWORD + "'",
                "GRANT SELECT, INSERT, UPDATE, DELETE ON etvaultguard.* TO '" + APP_USER + "'@'%'");
    }

    /** JDBC URL for the application account. */
    public static String url() {
        start();
        return container.getJdbcUrl();
    }

    /** JDBC URL and root credentials, for tests that need the schema owner (migrations). */
    public static String rootUrl() {
        start();
        return container.getJdbcUrl();
    }

    public static String rootPassword() {
        start();
        return container.getPassword();
    }

    /**
     * Removes everything the tests create, and puts the seeded access data back as it was after the
     * migrations (custom permissions and edited templates are reverted).
     */
    public static synchronized void reset() {
        start();
        execute("DELETE FROM sessions", "DELETE FROM webauthn_ceremonies", "DELETE FROM login_attempts", "DELETE FROM auth_exchanges", "DELETE FROM messages",
                "DELETE FROM system_settings", "DELETE FROM user_attributes", "DELETE FROM user_templates",
                "DELETE FROM system_owner", "DELETE FROM users",
                "DELETE FROM attribute_templates WHERE name NOT IN ('user', 'admin')",
                "DELETE FROM policies WHERE name IN (SELECT CONCAT('allow ', SUBSTRING(attr_key, 5)) FROM attribute_definitions WHERE is_custom = 1)",
                "DELETE FROM template_attributes WHERE attr_key IN (SELECT attr_key FROM attribute_definitions WHERE is_custom = 1)",
                "DELETE FROM attribute_definitions WHERE is_custom = 1",
                // The seeded templates: the user template gets back its 7 attributes, the admin template its 17.
                "DELETE FROM template_attributes WHERE template_id IN (1, 2)",
                "INSERT INTO template_attributes (template_id, attr_key, attr_value) SELECT 2, attr_key, 'true' FROM attribute_definitions WHERE is_custom = 0",
                "INSERT INTO template_attributes (template_id, attr_key, attr_value) VALUES "
                        + "(1,'can.account.change_password','true'),(1,'can.account.change_username','true'),(1,'can.files.manage','true'),"
                        + "(1,'can.password_manager.use','true'),(1,'can.settings.use','true'),(1,'can.styler.use','true'),"
                        + "(1,'can.vault_location.manage','true')");
    }

    /** Runs statements as the schema owner. */
    public static void execute(String... statements) {
        start();
        try (Connection c = DriverManager.getConnection(container.getJdbcUrl(), "root", container.getPassword());
             Statement s = c.createStatement()) {
            for (String sql : statements) {
                s.execute(sql);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Test database statement failed: " + e.getMessage(), e);
        }
    }

    /** Runs a query as the schema owner and returns the first column of every row as text. */
    public static java.util.List<String> query(String sql) {
        start();
        java.util.List<String> rows = new java.util.ArrayList<>();
        try (Connection c = DriverManager.getConnection(container.getJdbcUrl(), "root", container.getPassword());
             Statement s = c.createStatement();
             java.sql.ResultSet rs = s.executeQuery(sql)) {
            while (rs.next()) {
                rows.add(rs.getString(1));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Test database query failed: " + e.getMessage(), e);
        }
        return rows;
    }
}
