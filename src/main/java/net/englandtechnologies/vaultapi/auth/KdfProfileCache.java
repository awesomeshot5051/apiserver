package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;

/**
 * The Argon2 parameter sets currently stored in the users table, cached briefly.
 *
 * <p>Used to answer prelogin for a username that does not exist. A fake answer that always used
 * the configured defaults would look different from real accounts the day the defaults change
 * and old accounts keep their old parameters. Choosing from the sets that really exist keeps
 * fake and real answers indistinguishable. When every account uses the same set (the normal
 * case), there is only one choice.</p>
 */
@Component
public class KdfProfileCache {

    private static final Logger log = LoggerFactory.getLogger(KdfProfileCache.class);
    private static final long TTL_NANOS = Duration.ofSeconds(60).toNanos();

    private final UserRepository users;
    private final KdfParams defaults;

    private volatile List<KdfParams> cached = List.of();
    private volatile long loadedAt;
    private volatile boolean loaded;

    public KdfProfileCache(UserRepository users, VaultProperties properties) {
        this.users = users;
        VaultProperties.Kdf k = properties.kdf();
        this.defaults = new KdfParams(k.version(), k.iterations(), k.memoryKib(), k.parallelism()).validated();
        if (defaults.belowClientFloor()) {
            // Not an error: development and the integration tests use cheap settings on purpose. But a production server with
            // these would create accounts that normal clients refuse to sign in to, and that are cheap to guess offline.
            log.warn("vault.kdf is {} passes and {} KiB of memory. Current clients refuse anything below {} passes and {} KiB, so "
                            + "accounts created with these settings cannot be used with them. Use at least the defaults (3 passes, 65536 KiB) "
                            + "on a real server.", defaults.iterations(), defaults.memoryKib(), KdfParams.CLIENT_FLOOR_ITERATIONS,
                    KdfParams.CLIENT_FLOOR_MEMORY_KIB);
        }
    }

    /**
     * @return the configured parameters for new accounts
     */
    public KdfParams defaults() {
        return defaults;
    }

    /**
     * @param index any non-negative number; reduced to a valid position
     * @return one of the parameter sets in use, or the defaults if there are no accounts yet
     */
    public KdfParams pick(int index) {
        List<KdfParams> profiles = current();
        if (profiles.isEmpty()) {
            return defaults;
        }
        return profiles.get(index % profiles.size());
    }

    private List<KdfParams> current() {
        long now = System.nanoTime();
        if (!loaded || now - loadedAt > TTL_NANOS) {
            synchronized (this) {
                if (!loaded || now - loadedAt > TTL_NANOS) {
                    cached = users.distinctKdfProfiles();
                    loadedAt = System.nanoTime();
                    loaded = true;
                }
            }
        }
        return cached;
    }
}
