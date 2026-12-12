package net.englandtechnologies.vaultapi.mfa;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TotpTest {

    /** The RFC 6238 appendix B secret for HMAC-SHA1. */
    private static final byte[] RFC_SECRET = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @Test
    void matchesTheRfc6238TestVectors() {
        // The RFC lists eight digits; these are the last six of each.
        assertEquals("287082", Totp.codeFor(RFC_SECRET, Totp.stepAt(59)));
        assertEquals("081804", Totp.codeFor(RFC_SECRET, Totp.stepAt(1111111109L)));
        assertEquals("050471", Totp.codeFor(RFC_SECRET, Totp.stepAt(1111111111L)));
        assertEquals("005924", Totp.codeFor(RFC_SECRET, Totp.stepAt(1234567890L)));
        assertEquals("279037", Totp.codeFor(RFC_SECRET, Totp.stepAt(2000000000L)));
        assertEquals("353130", Totp.codeFor(RFC_SECRET, Totp.stepAt(20000000000L)));
    }

    @Test
    void acceptsTheCurrentStepAndOneEitherSide() {
        long now = 1_700_000_000L;
        long step = Totp.stepAt(now);
        assertEquals(step, Totp.verify(RFC_SECRET, Totp.codeFor(RFC_SECRET, step), now, 0));
        assertEquals(step - 1, Totp.verify(RFC_SECRET, Totp.codeFor(RFC_SECRET, step - 1), now, 0));
        assertEquals(step + 1, Totp.verify(RFC_SECRET, Totp.codeFor(RFC_SECRET, step + 1), now, 0));
        assertEquals(-1, Totp.verify(RFC_SECRET, Totp.codeFor(RFC_SECRET, step - 2), now, 0), "two steps back is too old");
        assertEquals(-1, Totp.verify(RFC_SECRET, Totp.codeFor(RFC_SECRET, step + 2), now, 0), "two steps ahead is too new");
    }

    @Test
    void aStepThatWasAlreadyUsedIsRefused() {
        long now = 1_700_000_000L;
        long step = Totp.stepAt(now);
        String code = Totp.codeFor(RFC_SECRET, step);
        assertEquals(-1, Totp.verify(RFC_SECRET, code, now, step), "the same step again");
        assertEquals(-1, Totp.verify(RFC_SECRET, Totp.codeFor(RFC_SECRET, step - 1), now, step), "an older step");
        assertEquals(step + 1, Totp.verify(RFC_SECRET, Totp.codeFor(RFC_SECRET, step + 1), now, step), "a newer one is fine");
    }

    @Test
    void refusesMalformedCodes() {
        long now = 1_700_000_000L;
        String good = Totp.codeFor(RFC_SECRET, Totp.stepAt(now));
        assertEquals(-1, Totp.verify(RFC_SECRET, null, now, 0));
        assertEquals(-1, Totp.verify(RFC_SECRET, "", now, 0));
        assertEquals(-1, Totp.verify(RFC_SECRET, good + "0", now, 0));
        assertEquals(-1, Totp.verify(RFC_SECRET, good.substring(1), now, 0));
        assertEquals(-1, Totp.verify(RFC_SECRET, "abcdef", now, 0));
        assertEquals(-1, Totp.verify(RFC_SECRET, "１２３４５６", now, 0), "full-width digits are not digits here");
        assertTrue(Totp.verify(RFC_SECRET, good.substring(0, 3) + " " + good.substring(3), now, 0) >= 0, "a space in the middle is allowed");
    }

    @Test
    void differentSecretsGiveDifferentCodes() {
        SecureRandom random = new SecureRandom();
        byte[] a = Totp.newSecret(random);
        byte[] b = Totp.newSecret(random);
        assertEquals(Totp.SECRET_BYTES, a.length);
        assertNotEquals(Totp.toBase32(a), Totp.toBase32(b));
    }

    @Test
    void base32AndTheAppAddressFollowTheKeyUriFormat() {
        assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Totp.toBase32(RFC_SECRET));
        String uri = Totp.otpauthUri("ETVaultGuard", "alice@example.com", RFC_SECRET);
        assertEquals("otpauth://totp/ETVaultGuard:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
                + "&issuer=ETVaultGuard&algorithm=SHA1&digits=6&period=30", uri);
    }
}
