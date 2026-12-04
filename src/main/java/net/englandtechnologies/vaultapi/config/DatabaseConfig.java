package net.englandtechnologies.vaultapi.config;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import javax.sql.DataSource;
import java.security.SecureRandom;
import java.time.Clock;

/**
 * Database pool, JDBC helper and shared infrastructure beans.
 *
 * <p>All SQL in this application is parameterized. Values are always bound as parameters and
 * never concatenated into SQL text.</p>
 */
@Configuration
public class DatabaseConfig {

    @Bean(destroyMethod = "close")
    public HikariDataSource dataSource(VaultProperties properties) {
        VaultProperties.Database db = properties.database();
        require(db.url(), "vault.database.url");
        require(db.username(), "vault.database.username");

        HikariConfig config = new HikariConfig();
        config.setPoolName("etvg-api");
        config.setJdbcUrl(db.url());
        config.setUsername(db.username());
        // No password: the account authenticates with its client certificate (see the JDBC URL).
        if (db.password() != null && !db.password().isBlank()) {
            config.setPassword(db.password());
        }
        config.setMaximumPoolSize(db.maxPoolSize());
        config.setMinimumIdle(Math.min(2, db.maxPoolSize()));
        config.setConnectionTimeout(db.connectTimeout().toMillis());
        // Fail startup loudly if the database cannot be reached, instead of starting half-working.
        config.setInitializationFailTimeout(db.connectTimeout().toMillis());
        config.setMaxLifetime(25 * 60 * 1000L);
        config.setKeepaliveTime(60_000L);
        return new HikariDataSource(config);
    }

    @Bean
    public JdbcClient jdbcClient(DataSource dataSource) {
        return JdbcClient.create(dataSource);
    }

    @Bean
    public PlatformTransactionManager transactionManager(DataSource dataSource) {
        return new DataSourceTransactionManager(dataSource);
    }

    @Bean
    public TransactionTemplate transactionTemplate(PlatformTransactionManager transactionManager) {
        return new TransactionTemplate(transactionManager);
    }

    /**
     * All timestamps in the database are UTC and come from this clock, never from the database
     * server's clock or time zone.
     */
    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    public SecureRandom secureRandom() {
        return new SecureRandom();
    }

    private static void require(String value, String key) {
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Missing required setting: " + key);
        }
    }
}
