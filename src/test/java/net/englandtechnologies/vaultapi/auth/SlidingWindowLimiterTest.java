package net.englandtechnologies.vaultapi.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SlidingWindowLimiterTest {

    @Test
    void allowsUpToTheLimitThenRefuses() {
        SlidingWindowLimiter limiter = new SlidingWindowLimiter(3, 60_000);
        assertTrue(limiter.tryAcquire("a").allowed());
        assertTrue(limiter.tryAcquire("a").allowed());
        assertTrue(limiter.tryAcquire("a").allowed());
        SlidingWindowLimiter.Decision refused = limiter.tryAcquire("a");
        assertFalse(refused.allowed());
        assertTrue(refused.retryAfterSeconds() >= 1 && refused.retryAfterSeconds() <= 60);
    }

    @Test
    void keysAreIndependent() {
        SlidingWindowLimiter limiter = new SlidingWindowLimiter(1, 60_000);
        assertTrue(limiter.tryAcquire("a").allowed());
        assertFalse(limiter.tryAcquire("a").allowed());
        assertTrue(limiter.tryAcquire("b").allowed());
    }

    @Test
    void onlyTheFirstRejectionInABurstIsFlagged() {
        SlidingWindowLimiter limiter = new SlidingWindowLimiter(1, 60_000);
        limiter.tryAcquire("a");
        assertTrue(limiter.tryAcquire("a").firstRejection());
        assertFalse(limiter.tryAcquire("a").firstRejection());
        assertFalse(limiter.tryAcquire("a").firstRejection());
    }

    @Test
    void theWindowSlides() throws Exception {
        SlidingWindowLimiter limiter = new SlidingWindowLimiter(1, 150);
        assertTrue(limiter.tryAcquire("a").allowed());
        assertFalse(limiter.tryAcquire("a").allowed());
        Thread.sleep(250);
        assertTrue(limiter.tryAcquire("a").allowed());
    }

    @Test
    void cleanupForgetsExpiredEntries() throws Exception {
        SlidingWindowLimiter limiter = new SlidingWindowLimiter(1, 50);
        limiter.tryAcquire("a");
        Thread.sleep(120);
        limiter.cleanup();
        assertEquals(true, limiter.tryAcquire("a").allowed());
    }

    @Test
    void ipv6AddressesInTheSame64AreOneClient() {
        assertEquals(RateLimiters.limiterKey("2001:db8:1:2:aaaa:bbbb:cccc:dddd"),
                RateLimiters.limiterKey("2001:db8:1:2:1111:2222:3333:4444"));
        assertFalse(RateLimiters.limiterKey("2001:db8:1:2::1").equals(RateLimiters.limiterKey("2001:db8:1:3::1")));
        assertEquals("203.0.113.9", RateLimiters.limiterKey("203.0.113.9"));
        assertEquals("unknown", RateLimiters.limiterKey(null));
    }

    @Test
    void failuresAreCountedAfterTheFactAndBlockOnceTheAllowanceIsUsed() {
        long[] now = {1_000_000};
        SlidingWindowLimiter limiter = new SlidingWindowLimiter(3, 60_000, () -> now[0]);
        assertFalse(limiter.isBlocked("a"), "an unknown key is not blocked, and asking creates nothing");
        limiter.record("a");
        limiter.record("a");
        assertFalse(limiter.isBlocked("a"));
        limiter.record("a");
        assertTrue(limiter.isBlocked("a"));
        assertFalse(limiter.isBlocked("b"));
        for (int i = 0; i < 100; i++) {
            limiter.record("a"); // a flood cannot grow the window past the allowance
        }
        now[0] += 59_000;
        assertTrue(limiter.isBlocked("a"));
        assertEquals(1, limiter.retryAfterSeconds("a"));
        now[0] += 1_001;
        assertFalse(limiter.isBlocked("a"), "the failures leave the window");
    }
}
