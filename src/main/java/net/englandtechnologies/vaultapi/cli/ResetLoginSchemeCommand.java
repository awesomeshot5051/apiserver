package net.englandtechnologies.vaultapi.cli;

import net.englandtechnologies.vaultapi.auth.UserRepository;
import net.englandtechnologies.vaultapi.auth.UsernameNormalizer;
import org.springframework.boot.ApplicationArguments;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Puts one account back on the v1 login: the rollback of an upgrade to the v2 login (docs/LOGIN_V2_PLAN.md). The registered v2
 * public key is removed and the account signs in with its auth key again.
 *
 * <p>It only works while the account still has its v1 hash, which the cleanup task clears after the retention period that follows
 * the first successful v2 login (14 days by default), and which a password change on a v2 account removes at once (the old hash
 * belongs to the old password, so it must not come back). An account without a v1 hash cannot be put back: reset its password
 * instead. It needs shell access to the server and the database account, so it is not a new way to attack the service.</p>
 */
@Component
public class ResetLoginSchemeCommand {

    private final UserRepository users;
    private final Clock clock;

    public ResetLoginSchemeCommand(UserRepository users, Clock clock) {
        this.users = users;
        this.clock = clock;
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
        if (user.get().authHash() == null) {
            System.err.println(username + " has no v1 hash any more (the retention period ended, or the password was changed after the "
                    + "upgrade), so it cannot be put back on v1. Reset the password instead.");
            return 1;
        }
        LocalDateTime now = LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
        if (!users.resetToV1(user.get().id(), now)) {
            System.err.println("Nothing was changed.");
            return 1;
        }
        System.out.println(username + " signs in with the v1 login again. Their v2 key was removed; the client upgrades them again at their next login.");
        return 0;
    }
}
