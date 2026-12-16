package net.englandtechnologies.vaultapi.sessionBinding;

import net.englandtechnologies.vaultapi.sessionBinding.ProofReplayCache.Result;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ProofReplayCacheTest {

    /** A clock the test moves by hand. */
    private static final class TestClock extends Clock {
        Instant now = Instant.parse("2026-12-13T12:00:00Z");

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private final TestClock clock = new TestClock();

    @Test
    void theSameKeyAndJtiTwiceIsAReplayButAnotherKeyOrJtiIsNot() {
        ProofReplayCache cache = new ProofReplayCache(clock, 10);
        long iat = clock.now.getEpochSecond();
        assertEquals(Result.NEW, cache.register("keyA", "jti-1", iat));
        assertEquals(Result.REPLAY, cache.register("keyA", "jti-1", iat));
        assertEquals(Result.NEW, cache.register("keyA", "jti-2", iat));
        assertEquals(Result.NEW, cache.register("keyB", "jti-1", iat), "another key may use the same jti");
        assertEquals(3, cache.size());
    }

    @Test
    void anEntryIsKeptForTwoMinutesAfterTheProofWasMadeAndThenForgotten() {
        ProofReplayCache cache = new ProofReplayCache(clock, 10);
        long iat = clock.now.getEpochSecond();
        cache.register("k", "j", iat);
        clock.now = clock.now.plusSeconds(119);
        assertEquals(Result.REPLAY, cache.register("k", "j", iat));
        clock.now = clock.now.plusSeconds(2);
        assertEquals(Result.NEW, cache.register("k", "j", iat), "after iat + 120 s the entry has expired (the proof itself is long refused by its age)");
    }

    @Test
    void theMemoryIsBoundedAndFailsClosedWhenFullOfLiveEntries() {
        ProofReplayCache cache = new ProofReplayCache(clock, 5);
        long iat = clock.now.getEpochSecond();
        for (int i = 0; i < 5; i++) {
            assertEquals(Result.NEW, cache.register("k", "j" + i, iat));
        }
        assertEquals(Result.FULL, cache.register("k", "one-more", iat));
        assertEquals(5, cache.size(), "nothing was added");
        assertEquals(Result.REPLAY, cache.register("k", "j0", iat), "a known proof is still recognized when the cache is full");
    }

    @Test
    void expiredEntriesAreDroppedToMakeRoom() {
        ProofReplayCache cache = new ProofReplayCache(clock, 5);
        long iat = clock.now.getEpochSecond();
        for (int i = 0; i < 5; i++) {
            cache.register("k", "j" + i, iat);
        }
        clock.now = clock.now.plusSeconds(121);
        assertEquals(Result.NEW, cache.register("k", "fresh", clock.now.getEpochSecond()));
        assertEquals(1, cache.size(), "the five expired ones were purged when room was needed");
    }

    @Test
    void aMillionDistinctProofsNeverGrowItPastTheLimit() {
        ProofReplayCache cache = new ProofReplayCache(clock, 1000);
        long iat = clock.now.getEpochSecond();
        for (int i = 0; i < 1_000_000; i++) {
            cache.register("k" + (i % 7), "jti-" + i, iat);
        }
        assertEquals(1000, cache.size());
    }
}
