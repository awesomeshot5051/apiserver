package net.englandtechnologies.vaultapi.cli;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.ClientKeyDerivation;
import net.englandtechnologies.vaultapi.auth.KdfParams;
import net.englandtechnologies.vaultapi.auth.KdfProfileCache;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.auth.UsernameNormalizer;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.springframework.stereotype.Component;

import java.io.Console;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.UUID;

/**
 * Creates the one SuperAdmin interactively, like {@code adduser}: it asks for the username, a
 * display name and the password (typed twice, hidden). It works only while no SuperAdmin exists,
 * and the database guarantees there can never be a second one.
 *
 * <p>Running it needs shell access to the server and its database credentials, so no extra
 * secret is needed. The password never leaves this process: the auth value is derived here exactly
 * as the client does it ({@link ClientKeyDerivation}) and only an Argon2id hash of that is
 * stored.</p>
 */
@Component
public class CreateSuperAdminCommand {

    private static final int MIN_PASSWORD_LENGTH = 12;
    private static final int MAX_PASSWORD_LENGTH = 128;

    private final AccountRepository accounts;
    private final KdfProfileCache kdfProfiles;
    private final ServerHasher hasher;
    private final SecureRandom random;
    private final Clock clock;

    public CreateSuperAdminCommand(AccountRepository accounts, KdfProfileCache kdfProfiles, ServerHasher hasher,
                                   SecureRandom random, Clock clock, net.englandtechnologies.vaultapi.config.LoginV2Settings loginSettings) {
        this.loginSettings = loginSettings;
        this.accounts = accounts;
        this.kdfProfiles = kdfProfiles;
        this.hasher = hasher;
        this.random = random;
        this.clock = clock;
    }

    private final net.englandtechnologies.vaultapi.config.LoginV2Settings loginSettings;

    int run(org.springframework.boot.ApplicationArguments args) {
        java.util.List<String> schemeValues = args.getOptionValues("scheme");
        Boolean v2 = Scheme.choose(schemeValues == null || schemeValues.isEmpty() ? null : schemeValues.getFirst(), loginSettings);
        if (v2 == null) {
            System.err.println("--scheme must be v1 or v2.");
            return 2;
        }
        Console console = System.console();
        if (console == null || !console.isTerminal()) {
            System.err.println("create-superadmin must be run in an interactive terminal so the password can be typed hidden.");
            return 2;
        }
        if (accounts.superAdminExists()) {
            System.err.println("A SuperAdmin already exists. There can be only one.");
            return 1;
        }

        System.out.println("Creating the SuperAdmin account (there is exactly one).");
        String rawUsername = console.readLine("Username: ");
        String username = rawUsername == null ? null : UsernameNormalizer.normalize(rawUsername).orElse(null);
        if (username == null) {
            System.err.println("Invalid username. Use 3 to 64 letters, digits or . _ - @ +");
            return 2;
        }
        String displayName = console.readLine("Display name [%s]: ", username);
        displayName = displayName == null || displayName.isBlank() ? username : displayName.trim();
        if (displayName.length() > 100 || displayName.codePoints().anyMatch(Character::isISOControl)) {
            System.err.println("The display name must be 1 to 100 characters with no control characters.");
            return 2;
        }

        char[] password = console.readPassword("Password: ");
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
            AccountRepository.NewAccount account;
            String id = UUID.randomUUID().toString();
            if (v2) {
                // The SuperAdmin signs in with the v2 login from the start: only the public key is stored.
                byte[] publicKey = ClientKeyDerivation.deriveSignPublicKey(password, salt, kdf);
                account = AccountRepository.NewAccount.v2(id, username, displayName, salt, kdf, publicKey, "ACTIVE", false, null);
            } else {
                byte[] authKey = ClientKeyDerivation.deriveAuthKey(password, salt, kdf);
                String authHash;
                try {
                    authHash = hasher.hash(ClientKeyDerivation.encode(authKey));
                } finally {
                    Arrays.fill(authKey, (byte) 0);
                }
                account = new AccountRepository.NewAccount(id, username, displayName, salt, kdf, authHash, "ACTIVE", false);
            }

            LocalDateTime now = LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
            try {
                accounts.createSuperAdmin(account, now);
            } catch (ApiException e) {
                System.err.println("username_taken".equals(e.code())
                        ? "That username already exists."
                        : "A SuperAdmin already exists. There can be only one.");
                return 1;
            }
            System.out.println("Created SuperAdmin " + username + " (id " + id + ") on the " + (v2 ? "v2" : "v1 (old)")
                    + " login. You can now sign in with the client" + (v2 ? " (version 12.1 or newer)." : "."));
            return 0;
        } finally {
            if (password != null) Arrays.fill(password, '\0');
            if (confirm != null) Arrays.fill(confirm, '\0');
        }
    }
}
