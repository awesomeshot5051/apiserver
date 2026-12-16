package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.config.LoginV2Settings;
import org.springframework.stereotype.Component;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;

/**
 * Hands out and uses up the single-use challenges of the v2 protocol. A challenge is 32 random bytes, valid for a short time
 * (60 seconds by default), for one purpose and one username. It is stored only as a SHA-256, and a name that does not exist
 * gets exactly the same treatment as one that does, so asking for a challenge reveals nothing about accounts.
 */
@Component
public class LoginChallengeService {

    public static final int CHALLENGE_BYTES = LoginTranscript.CHALLENGE_BYTES;

    private final AuthExchangeRepository exchanges;
    private final ServerSecrets secrets;
    private final LoginV2Settings settings;
    private final SecureRandom random;

    public LoginChallengeService(AuthExchangeRepository exchanges, ServerSecrets secrets, LoginV2Settings settings,
                                 SecureRandom random) {
        this.exchanges = exchanges;
        this.secrets = secrets;
        this.settings = settings;
        this.random = random;
    }

    /**
     * @param canonicalUsername the normalized name, whether or not an account has it
     * @param userId            the account id, or null for a name that does not exist
     * @return the challenge, to send to the client (the only time the server holds the raw value)
     */
    public byte[] issue(ExchangePurpose purpose, String canonicalUsername, String userId, LocalDateTime now) {
        byte[] challenge = new byte[CHALLENGE_BYTES];
        random.nextBytes(challenge);
        exchanges.insert(sha256(challenge), purpose, secrets.usernameHash(canonicalUsername), userId, now,
                now.plus(settings.loginV2().challengeLifetime()));
        return challenge;
    }

    /**
     * @return true if the challenge was handed out for this purpose and this name, had not been used and had not expired, and
     * is now used up. False for everything else, without saying which.
     */
    public boolean consume(ExchangePurpose purpose, byte[] challenge, String canonicalUsername, LocalDateTime now) {
        return exchanges.consume(sha256(challenge), purpose, secrets.usernameHash(canonicalUsername), now);
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
