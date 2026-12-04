package net.englandtechnologies.vaultapi.cli;

import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.springframework.stereotype.Component;

/**
 * Applies database migrations with the schema-owner account ({@code vault.migrate.*}).
 *
 * <p>The production database was created by hand before migrations existed and already contains
 * everything in V1 and V2. So on the first run against a database that has tables but no
 * migration history, Flyway records version 2 as the baseline and applies only later versions.
 * On a completely empty database it applies V1 and V2 normally. The web service account is
 * never used here and never has the rights to change the schema.</p>
 */
@Component
public class MigrateCommand {

    private static final String BASELINE_VERSION = "2";

    private final VaultProperties properties;

    public MigrateCommand(VaultProperties properties) {
        this.properties = properties;
    }

    int run() {
        String migrateUrl = properties.migrate().url();
        String url = (migrateUrl != null && !migrateUrl.isBlank())
                ? migrateUrl
                : require(properties.database().url(), "vault.database.url");
        String user = require(properties.migrate().username(), "vault.migrate.username");
        String password = properties.migrate().password();

        Flyway flyway = Flyway.configure()
                .dataSource(url, user, password)
                .locations("classpath:db/migration")
                .baselineOnMigrate(true)
                .baselineVersion(BASELINE_VERSION)
                .baselineDescription("Existing production schema, created by hand")
                .validateOnMigrate(true)
                .cleanDisabled(true)
                .load();

        MigrateResult result = flyway.migrate();
        System.out.println("Migrations applied: " + result.migrationsExecuted);
        // targetSchemaVersion is empty when there was nothing to apply, so ask the database itself.
        var current = flyway.info().current();
        System.out.println("Schema version now: " + (current == null ? "none" : current.getVersion()));
        return result.success ? 0 : 1;
    }

    private static String require(String value, String key) {
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Missing required setting: " + key);
        }
        return value;
    }
}
