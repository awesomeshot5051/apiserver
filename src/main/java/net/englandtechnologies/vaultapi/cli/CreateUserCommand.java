package net.englandtechnologies.vaultapi.cli;

import net.englandtechnologies.vaultapi.auth.ClientKeyDerivation;
import net.englandtechnologies.vaultapi.auth.KdfProfileCache;
import net.englandtechnologies.vaultapi.auth.KdfParams;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.auth.UserRepository;
import net.englandtechnologies.vaultapi.config.LoginV2Settings;
import net.englandtechnologies.vaultapi.auth.UsernameNormalizer;
import org.springframework.boot.ApplicationArguments;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Component;

import java.io.Console;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

/**
 * Creates an account from the command line.
 *
 * <p>Because login option (b) never sends the password, an account cannot be created with plain
 * SQL. This command asks for the password, derives the auth value exactly as the client does
 * (see {@link ClientKeyDerivation}), stores only an Argon2id hash of it, and assigns one
 * attribute template. The template is not copied: it stays the single source of truth and
 * effective attributes are computed when a decision is made.</p>
 *
 * <p>The password is read from the terminal with echo off. It is never accepted as an argument
 * and never printed.</p>
 */
@Component
public class CreateUserCommand {

    private static final int MIN_PASSWORD_LENGTH = 12;
    private static final int MAX_PASSWORD_LENGTH = 128;

    private final UserRepository users;
    private final KdfProfileCache kdfProfiles;
    private final ServerHasher hasher;
    private final SecureRandom random;
    private final Clock clock;
    private final LoginV2Settings loginSettings;

    public CreateUserCommand(UserRepository users, KdfProfileCache kdfProfiles, ServerHasher hasher,
                             SecureRandom random, Clock clock, LoginV2Settings loginSettings) {
        this.loginSettings = loginSettings;
        this.users = users;
        this.kdfProfiles = kdfProfiles;
        this.hasher = hasher;
        this.random = random;
        this.clock = clock;
    }

    int run(ApplicationArguments args) {
        String rawUsername = single(args, "username");
        if (rawUsername == null) {
            System.err.println("Missing --username=NAME");
            return 2;
        }
        String username = UsernameNormalizer.normalize(rawUsername).orElse(null);
        if (username == null) {
            System.err.println("Invalid username. Use 3 to 64 letters, digits or . _ - @ +");
            return 2;
        }
        String displayName = single(args, "display-name");
        if (displayName == null || displayName.isBlank()) {
            displayName = rawUsername.trim();
        }
        if (displayName.length() > 100) {
            System.err.println("Display name is longer than 100 characters.");
            return 2;
        }
        String template = single(args, "template");
        if (template == null) {
            template = "user";
        }
        Boolean v2 = Scheme.choose(single(args, "scheme"), loginSettings);
        if (v2 == null) {
            System.err.println("--scheme must be v1 or v2.");
            return 2;
        }

        Console console = System.console();
        if (console == null || !console.isTerminal()) {
            System.err.println("create-user must be run in an interactive terminal so the password can be typed hidden.");
            return 2;
        }

        char[] password = console.readPassword("Password for %s: ", username);
        char[] confirm = console.readPassword("Repeat password: ");
        try {
            if (password == null || confirm == null || !Arrays.equals(password, confirm)) {
                System.err.println("The passwords do not match.");
                return 2;
            }
            if (password.length < MIN_PASSWORD_LENGTH || password.length > MAX_PASSWORD_LENGTH) {
                System.err.println("The password must be " + MIN_PASSWORD_LENGTH + " to " + MAX_PASSWORD_LENGTH + " characters.");
                return 2;
            }

            KdfParams kdf = kdfProfiles.defaults();
            byte[] salt = new byte[16];
            random.nextBytes(salt);

            String authHash = null;
            byte[] publicKey = null;
            if (v2) {
                // The account signs in with the v2 login from the start: only the public key is stored, no auth hash exists.
                publicKey = ClientKeyDerivation.deriveSignPublicKey(password, salt, kdf);
            } else {
                byte[] authKey = ClientKeyDerivation.deriveAuthKey(password, salt, kdf);
                try {
                    authHash = hasher.hash(ClientKeyDerivation.encode(authKey));
                } finally {
                    Arrays.fill(authKey, (byte) 0);
                }
            }

            String id = UUID.randomUUID().toString();
            LocalDateTime now = LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
            try {
                users.createUser(id, username, displayName, salt, kdf, authHash, publicKey, template, now);
            } catch (DuplicateKeyException e) {
                System.err.println("That username already exists.");
                return 1;
            } catch (IllegalArgumentException e) {
                System.err.println(e.getMessage());
                return 1;
            }

            System.out.println("Created user " + username + " (id " + id + ") with template " + template + ", on the "
                    + (v2 ? "v2" : "v1 (old)") + " login.");
            return 0;
        } finally {
            if (password != null) Arrays.fill(password, '\0');
            if (confirm != null) Arrays.fill(confirm, '\0');
        }
    }

    private static String single(ApplicationArguments args, String name) {
        List<String> values = args.getOptionValues(name);
        return values == null || values.isEmpty() ? null : values.getFirst();
    }
}
