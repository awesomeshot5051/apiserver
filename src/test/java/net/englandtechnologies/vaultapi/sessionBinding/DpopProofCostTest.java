package net.englandtechnologies.vaultapi.sessionBinding;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Measures what a proof costs the server before any rate limit can look at it (the proof is parsed in the filter, ahead of
 * authentication). The numbers are printed so a report can quote them; the only assertion is a generous sanity bound, because a
 * timing assertion tight enough to mean something would be flaky.
 *
 * <p>Cases, from cheapest to dearest for the server: a proof that is too long, one that is not three segments, one whose
 * segments are not JSON, one whose header and claims are well formed but whose signature is wrong (with a fresh key each time,
 * which makes the server validate a new point every time), and a fully valid one.</p>
 */
class DpopProofCostTest {

    private static final int WARM = 3000;
    private static final int RUNS = 20000;

    private static String b64(String text) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    private interface Maker {
        String make(int i);
    }

    private static double microsPerProof(Maker maker) {
        List<String> proofs = new ArrayList<>(RUNS + WARM);
        for (int i = 0; i < RUNS + WARM; i++) {
            proofs.add(maker.make(i));
        }
        for (int i = 0; i < WARM; i++) {
            try {
                DpopProofParser.parse(proofs.get(i));
            } catch (DpopProofParser.DpopException ignored) {
                // expected for the refused cases
            }
        }
        long start = System.nanoTime();
        for (int i = WARM; i < RUNS + WARM; i++) {
            try {
                DpopProofParser.parse(proofs.get(i));
            } catch (DpopProofParser.DpopException ignored) {
                // expected for the refused cases
            }
        }
        return (System.nanoTime() - start) / 1000.0 / RUNS;
    }

    @Test
    void whatAProofCostsBeforeAnyRateLimit() {
        Random random = new Random(42);
        double tooLong = microsPerProof(i -> "A".repeat(1025));
        double notThreeSegments = microsPerProof(i -> "aaaa.bbbb");
        double notJson = microsPerProof(i -> b64("not json") + "." + b64("not json") + "." + "A".repeat(86));
        // A well formed proof from a fresh key with a signature that is wrong (random bytes of the right length).
        double wrongSignatureFreshKey = microsPerProof(i -> {
            TestDpop fresh = new TestDpop(seed(random));
            TestDpop.Parts parts = fresh.parts("GET", "/v1/health", null, null);
            String good = fresh.sign(parts);
            String[] pieces = good.split("\\.");
            byte[] bad = new byte[64];
            random.nextBytes(bad);
            return pieces[0] + "." + pieces[1] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(bad);
        });
        // The dearest refusal: a proof that was valid, with one claim changed afterwards. Header, key and signature all have the shape of
        // a real one, so nothing is refused until the signature itself is checked.
        double tamperedAfterSigning = microsPerProof(i -> {
            TestDpop fresh = new TestDpop(seed(random));
            String[] pieces = fresh.proof("GET", "/v1/health", null, null).split("\\.");
            String claims = new String(Base64.getUrlDecoder().decode(pieces[1]), StandardCharsets.UTF_8).replace("/v1/health", "/v1/healtX");
            return pieces[0] + "." + b64(claims) + "." + pieces[2];
        });
        double validFreshKey = microsPerProof(i -> {
            TestDpop fresh = new TestDpop(seed(random));
            return fresh.proof("GET", "/v1/health", null, null);
        });
        System.out.printf("DPoP proof cost per proof (microseconds): too long %.2f, not three segments %.2f, not JSON %.2f, "
                        + "random signature and a fresh key %.2f, claim changed after signing (full verification) %.2f, fully valid %.2f%n",
                tooLong, notThreeSegments, notJson, wrongSignatureFreshKey, tamperedAfterSigning, validFreshKey);
        assertTrue(tamperedAfterSigning < 5000, "a wrong proof must stay far cheaper than a login (milliseconds), got " + tamperedAfterSigning);
    }

    private static byte[] seed(Random random) {
        byte[] seed = new byte[32];
        random.nextBytes(seed);
        return seed;
    }
}
