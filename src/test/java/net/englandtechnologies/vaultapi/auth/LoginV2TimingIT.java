package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.auth.LoginTranscript.Purpose;
import net.englandtechnologies.vaultapi.auth.V2Flow.V2User;
import net.englandtechnologies.vaultapi.support.Api;
import net.englandtechnologies.vaultapi.support.IntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A coarse timing smoke test of the v2 login: an unknown name, a wrong signature and a valid signature, interleaved, after a
 * warm-up, compared by their median. It fails only on a large gap, because on a shared machine with an in-process server and a
 * real database a tight bound would flap. It cannot prove constant time; it can only catch the kind of mistake that makes one
 * path obviously slower (for example an extra password hash for one case). It prints what it measured.
 *
 * <p>Thresholds: the unknown name and the wrong signature do the same work, so their medians must be within a factor of 3 and
 * 20 ms of each other. The valid signature also creates a session, so it is allowed to be slower: within a factor of 6 of the
 * wrong signature.</p>
 */
@Testcontainers(disabledWithoutDocker = true)
class LoginV2TimingIT extends IntegrationTest {

    private static final int WARM_UP = 25;
    private static final int ROUNDS = 80;

    @Autowired AccountRepository accounts;
    @Autowired ServerHasher hasher;
    Api api;
    V2Flow flow;
    V2User alice;

    @BeforeEach
    void setUp() {
        api = new Api(mvc, accounts, hasher);
        flow = new V2Flow(api);
        alice = flow.v2Account("alice");
    }

    private long timeLogin(String name, V2User signer, byte[] wrongKeySeed, int expectedStatus) {
        JsonNode begin = flow.begin(name); // not timed
        TestEd25519 key = wrongKeySeed == null ? signer.key() : new TestEd25519(wrongKeySeed);
        byte[] signature = key.sign(V2Flow.transcript(Purpose.LOGIN, begin, signer.publicKey(), "").encode());
        long start = System.nanoTime();
        MvcResult r = flow.loginWith(name, begin, signature);
        long elapsed = System.nanoTime() - start;
        assertEquals(expectedStatus, api.status(r));
        return elapsed;
    }

    private static double medianMillis(List<Long> nanos) {
        List<Long> sorted = new ArrayList<>(nanos);
        Collections.sort(sorted);
        return sorted.get(sorted.size() / 2) / 1_000_000.0;
    }

    @Test
    void theThreeOutcomesTakeComparableTime() {
        for (int i = 0; i < WARM_UP; i++) {
            timeLogin("nobody", alice, new byte[32], 401);
            timeLogin("alice", alice, new byte[32], 401);
            // Each failure above is counted against alice, so keep her unlocked between rounds.
            org.junit.jupiter.api.Assertions.assertNotNull(api);
            net.englandtechnologies.vaultapi.support.TestDatabase.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL, lockout_count = 0");
            timeLogin("alice", alice, null, 200);
        }
        List<Long> unknown = new ArrayList<>();
        List<Long> wrong = new ArrayList<>();
        List<Long> valid = new ArrayList<>();
        for (int i = 0; i < ROUNDS; i++) {
            unknown.add(timeLogin("nobody", alice, new byte[32], 401));
            wrong.add(timeLogin("alice", alice, new byte[32], 401));
            net.englandtechnologies.vaultapi.support.TestDatabase.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL, lockout_count = 0");
            valid.add(timeLogin("alice", alice, null, 200));
        }
        double u = medianMillis(unknown);
        double w = medianMillis(wrong);
        double v = medianMillis(valid);
        System.out.printf("TIMING v2 login medians over %d rounds: unknown name %.2f ms, wrong signature %.2f ms, valid signature %.2f ms%n",
                ROUNDS, u, w, v);

        assertTrue(Math.abs(u - w) <= 20.0 || Math.max(u, w) / Math.min(u, w) <= 3.0,
                "unknown name (" + u + " ms) and wrong signature (" + w + " ms) differ a lot");
        assertTrue(Math.max(u, w) / Math.min(u, w) <= 3.0 || Math.abs(u - w) <= 20.0);
        assertTrue(v / w <= 6.0 && w / v <= 6.0, "valid signature (" + v + " ms) and wrong signature (" + w + " ms) differ a lot");
    }
}
