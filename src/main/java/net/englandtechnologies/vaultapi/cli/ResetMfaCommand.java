package net.englandtechnologies.vaultapi.cli;

import net.englandtechnologies.vaultapi.auth.UserRepository;
import net.englandtechnologies.vaultapi.auth.UsernameNormalizer;
import net.englandtechnologies.vaultapi.mfa.MfaRepository;
import org.springframework.boot.ApplicationArguments;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Removes every second factor (authenticator app, recovery codes, passkeys) of one account. This is the way
 * back in for the SuperAdmin, who nobody else may reset, and for anyone when no administrator is left to do
 * it. It needs shell access to the server and the database account, so it is not a new way to attack the
 * service. The password is not touched.
 */
@Component
public class ResetMfaCommand {

    private final UserRepository users;
    private final MfaRepository mfa;

    public ResetMfaCommand(UserRepository users, MfaRepository mfa) {
        this.users = users;
        this.mfa = mfa;
    }

    int run(ApplicationArguments args) {
        List<String> values = args.getOptionValues("username");
        String username = values == null || values.isEmpty() ? null : UsernameNormalizer.normalize(values.getFirst()).orElse(null);
        if (username == null) {
            System.err.println("Missing or invalid --username=NAME");
            return 2;
        }
        var user = users.findByUsername(username);
        if (user.isEmpty()) {
            System.err.println("No such user.");
            return 1;
        }
        mfa.deleteAllFactors(user.get().id());
        System.out.println("Removed every second factor of " + username + ". They sign in with the password alone until they set new ones up.");
        return 0;
    }
}
