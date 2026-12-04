package net.englandtechnologies.vaultapi;

import org.springframework.boot.Banner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.scheduling.annotation.EnableScheduling;

import java.util.Map;

/**
 * Entry point for the ETVaultGuard API server.
 *
 * <p>The same jar runs in two modes:</p>
 * <ul>
 * <li>{@code java -jar etvaultguard-api.jar} starts the HTTPS web service.</li>
 * <li>{@code java -jar etvaultguard-api.jar <command> [options]} runs one administrative
 * command and exits. Commands: {@code migrate} and {@code create-user}.</li>
 * </ul>
 *
 * <p>In command mode there is no web server and beans are created lazily, so a command only
 * needs the configuration it actually uses. For example {@code migrate} never opens the
 * web service's database pool.</p>
 */
@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
public class VaultApiApplication {

    public static void main(String[] args) {
        boolean command = args.length > 0 && !args[0].startsWith("-");

        SpringApplication app = new SpringApplication(VaultApiApplication.class);
        if (command) {
            app.setWebApplicationType(WebApplicationType.NONE);
            app.setLazyInitialization(true);
            app.setBannerMode(Banner.Mode.OFF);
            // Scheduled beans are never lazy in Spring Boot, so switch the housekeeping task off
            // in command mode. Otherwise every command would open the web service's database pool.
            app.setDefaultProperties(Map.of("vault.maintenance.enabled", "false"));
        }

        ConfigurableApplicationContext context = app.run(args);

        if (command) {
            System.exit(SpringApplication.exit(context));
        }
    }
}
