package net.englandtechnologies.vaultapi.sessionBinding;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

/**
 * Remembers which proofs a session key has already used, so a captured request cannot be sent again while its proof is still
 * fresh. An entry is the key's thumbprint and the proof's {@code jti}; it is kept until two minutes after the proof's
 * {@code iat}, which is longer than a proof is accepted (one minute either side).
 *
 * <p>The memory is bounded: at most {@link #DEFAULT_MAX_ENTRIES} entries. When it is full, expired entries are dropped first;
 * if it is still full the proof is refused (it fails closed, as {@link Result#FULL}) rather than the cache growing without
 * limit. Only proofs made with the key of a real session are registered (the caller does that after the session was found and
 * the key matched), so someone who can only make up keys cannot fill it.</p>
 *
 * <p>The cache lives in this process. After a restart it is empty, so a captured proof can be sent again against the same
 * request for as long as it stays fresh, at most one minute. That window is part of the design and is stated in
 * docs/THREAT_MODEL.md.</p>
 */
@Component
public class ProofReplayCache {

    public static final int DEFAULT_MAX_ENTRIES = 100_000;
    /** How long an entry outlives the proof's iat, in seconds. */
    static final long RETENTION_SECONDS = 120;

    public enum Result { NEW, REPLAY, FULL }

    private final Clock clock;
    private final int maxEntries;
    private final Map<String, Long> expiryByKey = new HashMap<>();

    @Autowired
    public ProofReplayCache(Clock clock) {
        this(clock, DEFAULT_MAX_ENTRIES);
    }

    ProofReplayCache(Clock clock, int maxEntries) {
        this.clock = clock;
        this.maxEntries = maxEntries;
    }

    /**
     * @return NEW and remembers the proof; REPLAY if this key already used this jti; FULL if there is no room (nothing is stored)
     */
    public synchronized Result register(String thumbprint, String jti, long iat) {
        long now = clock.instant().getEpochSecond();
        String key = thumbprint + ":" + jti;
        Long known = expiryByKey.get(key);
        if (known != null && known > now) {
            return Result.REPLAY;
        }
        if (expiryByKey.size() >= maxEntries) {
            purge(now);
            if (expiryByKey.size() >= maxEntries) {
                return Result.FULL;
            }
        }
        expiryByKey.put(key, iat + RETENTION_SECONDS);
        return Result.NEW;
    }

    /** The number of entries held, for tests and monitoring. */
    public synchronized int size() {
        return expiryByKey.size();
    }

    private void purge(long now) {
        Iterator<Map.Entry<String, Long>> it = expiryByKey.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue() <= now) {
                it.remove();
            }
        }
    }
}
