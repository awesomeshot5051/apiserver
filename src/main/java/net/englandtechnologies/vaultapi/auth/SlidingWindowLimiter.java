package net.englandtechnologies.vaultapi.auth;

import java.util.ArrayDeque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Allows at most {@code limit} requests per key inside a sliding time window, kept in memory.
 *
 * <p>Rejected requests are not counted, so hammering a blocked key does not extend its block.
 * State is per process. That is correct for the single API server this project runs.</p>
 */
public final class SlidingWindowLimiter {

    /**
     * @param allowed           whether the request may proceed
     * @param retryAfterSeconds when to try again, 0 if allowed
     * @param firstRejection    true only for the first rejection since the key was last allowed,
     *                          so audit rows are written once per burst instead of once per request
     */
    public record Decision(boolean allowed, long retryAfterSeconds, boolean firstRejection) {
    }

    private static final class Window {
        final ArrayDeque<Long> hits = new ArrayDeque<>();
        boolean rejecting;
    }

    private static final int MAX_KEYS = 100_000;

    private final int limit;
    private final long windowMillis;
    private final LongSupplier clockMillis;
    private final Map<String, Window> windows = new ConcurrentHashMap<>();

    public SlidingWindowLimiter(int limit, long windowMillis) {
        this(limit, windowMillis, System::currentTimeMillis);
    }

    SlidingWindowLimiter(int limit, long windowMillis, LongSupplier clockMillis) {
        this.limit = limit;
        this.windowMillis = windowMillis;
        this.clockMillis = clockMillis;
    }

    public Decision tryAcquire(String key) {
        if (windows.size() > MAX_KEYS) {
            cleanup();
        }
        long now = clockMillis.getAsLong();
        Window w = windows.computeIfAbsent(key, k -> new Window());
        synchronized (w) {
            evict(w, now);
            if (w.hits.size() >= limit) {
                long retry = (w.hits.peekFirst() + windowMillis - now + 999) / 1000;
                boolean first = !w.rejecting;
                w.rejecting = true;
                return new Decision(false, Math.max(1, retry), first);
            }
            w.rejecting = false;
            w.hits.addLast(now);
            return new Decision(true, 0, false);
        }
    }

    /**
     * @return true if the key has used up its allowance inside the window. Counts nothing, so asking is free.
     */
    public boolean isBlocked(String key) {
        Window w = windows.get(key);
        if (w == null) {
            return false;
        }
        synchronized (w) {
            evict(w, clockMillis.getAsLong());
            return w.hits.size() >= limit;
        }
    }

    /**
     * Counts one event for the key, whatever the allowance (used for failures, which are counted after the fact).
     * The window holds at most {@code limit} events, so a flood cannot grow it.
     */
    public void record(String key) {
        if (windows.size() > MAX_KEYS) {
            cleanup();
        }
        long now = clockMillis.getAsLong();
        Window w = windows.computeIfAbsent(key, k -> new Window());
        synchronized (w) {
            evict(w, now);
            if (w.hits.size() < limit) {
                w.hits.addLast(now);
            }
        }
    }

    /**
     * @return seconds until the oldest counted event leaves the window, at least 1
     */
    public long retryAfterSeconds(String key) {
        Window w = windows.get(key);
        if (w == null) {
            return 1;
        }
        synchronized (w) {
            long now = clockMillis.getAsLong();
            evict(w, now);
            return w.hits.isEmpty() ? 1 : Math.max(1, (w.hits.peekFirst() + windowMillis - now + 999) / 1000);
        }
    }

    /**
     * Drops windows with no recent activity. Called periodically and when the map grows large.
     */
    public void cleanup() {
        long now = clockMillis.getAsLong();
        for (Map.Entry<String, Window> entry : windows.entrySet()) {
            Window w = entry.getValue();
            synchronized (w) {
                evict(w, now);
                if (w.hits.isEmpty()) {
                    windows.remove(entry.getKey(), w);
                }
            }
        }
    }

    private void evict(Window w, long now) {
        while (!w.hits.isEmpty() && now - w.hits.peekFirst() >= windowMillis) {
            w.hits.pollFirst();
        }
    }
}
