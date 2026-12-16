package net.englandtechnologies.vaultapi.cli;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.ExitCodeGenerator;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Runs administrative commands: {@code java -jar etvaultguard-api.jar <command> [options]}.
 *
 * <p>Does nothing when no command is given, which is the normal web service start. Command
 * output goes to the console. Passwords are never printed or logged.</p>
 */
@Component
public class CliRunner implements ApplicationRunner, ExitCodeGenerator {

    private final ObjectProvider<MigrateCommand> migrate;
    private final ObjectProvider<CreateUserCommand> createUser;
    private final ObjectProvider<CreateSuperAdminCommand> createSuperAdmin;
    private final ObjectProvider<ResetMfaCommand> resetMfa;
    private final ObjectProvider<ResetLoginSchemeCommand> resetLoginScheme;

    private volatile int exitCode = 0;

    public CliRunner(ObjectProvider<MigrateCommand> migrate, ObjectProvider<CreateUserCommand> createUser,
                     ObjectProvider<CreateSuperAdminCommand> createSuperAdmin,
                     ObjectProvider<ResetMfaCommand> resetMfa, ObjectProvider<ResetLoginSchemeCommand> resetLoginScheme) {
        this.migrate = migrate;
        this.createUser = createUser;
        this.createSuperAdmin = createSuperAdmin;
        this.resetMfa = resetMfa;
        this.resetLoginScheme = resetLoginScheme;
    }

    @Override
    public void run(ApplicationArguments args) {
        List<String> positional = args.getNonOptionArgs();
        if (positional.isEmpty()) {
            return;
        }
        String command = positional.getFirst();
        try {
            switch (command) {
                case "migrate" -> exitCode = migrate.getObject().run();
                case "create-user" -> exitCode = createUser.getObject().run(args);
                case "create-superadmin" -> exitCode = createSuperAdmin.getObject().run(args);
                case "reset-mfa" -> exitCode = resetMfa.getObject().run(args);
                case "reset-login-scheme" -> exitCode = resetLoginScheme.getObject().run(args);
                default -> {
                    System.err.println("Unknown command: " + command);
                    printUsage();
                    exitCode = 2;
                }
            }
        } catch (Exception e) {
            // Show the reason, never a stack trace that could include connection details.
            System.err.println("Command failed: " + e.getClass().getSimpleName() + ": " + safeMessage(e));
            exitCode = 1;
        }
    }

    @Override
    public int getExitCode() {
        return exitCode;
    }

    private static String safeMessage(Exception e) {
        String m = e.getMessage();
        if (m == null) {
            return "(no message)";
        }
        String line = m.lines().findFirst().orElse("(no message)");
        // Driver and Flyway messages can contain the whole JDBC URL, which may carry a keystore
        // password in its query string. Never print one.
        return line.replaceAll("jdbc:[^\\s)]*", "jdbc:(url hidden)");
    }

    private static void printUsage() {
        System.err.println("""
                Usage:
                  java -jar etvaultguard-api.jar                      start the HTTPS service
                  java -jar etvaultguard-api.jar migrate               apply database migrations
                  java -jar etvaultguard-api.jar create-superadmin     create the one SuperAdmin (asks for username and password)
                  java -jar etvaultguard-api.jar create-user --username=NAME [--display-name=TEXT] [--template=user|admin]
                  java -jar etvaultguard-api.jar reset-mfa --username=NAME   remove an account's second factors (lost device)
                  java -jar etvaultguard-api.jar reset-login-scheme --username=NAME   put an account back on the v1 login (rollback of an upgrade)
                """);
    }
}
