package net.englandtechnologies.vaultapi.mfa;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PasskeyApprovalUnitTest {

    @Test
    void theAlphabetHasNoLookAlikeCharactersAndThirtyOneSymbols() {
        assertEquals(31, PasskeyService.CODE_ALPHABET.length());
        assertEquals(8, PasskeyService.CODE_LENGTH);
        for (char c : "01OIL".toCharArray()) {
            assertTrue(PasskeyService.CODE_ALPHABET.indexOf(c) < 0, "must not contain " + c);
        }
        assertEquals(PasskeyService.CODE_ALPHABET.length(), PasskeyService.CODE_ALPHABET.chars().distinct().count());
    }

    @Test
    void aTypedCodeIsNormalizedAndAnythingElseIsRefused() {
        assertEquals("ABCDEFGH", PasskeyService.normalizeCode("abcd-efgh"));
        assertEquals("ABCDEFGH", PasskeyService.normalizeCode(" ab cd ef gh "));
        assertEquals("ABCD2345", PasskeyService.normalizeCode("ABCD2345"));
        for (String bad : new String[]{null, "", "ABCDEFG", "ABCDEFGHJ", "ABCDEFG0", "ABCDEFGO", "ABCDEFG1", "ABCDEFGI", "ABCDEFGL",
                "ABCDEFGÉ", "A".repeat(100), "ABCD\nEFGH"}) {
            assertNull(PasskeyService.normalizeCode(bad), String.valueOf(bad));
        }
    }

    @Test
    void theNetworkShownIsCoarseAndOnlyWhenTheAddressIsAClientsOwn() {
        assertEquals("203.0.113.x", PasskeyService.region("203.0.113.7"));
        assertEquals("198.51.100.x", PasskeyService.region("198.51.100.200"));
        assertEquals("2001:0db8:0000::/48", PasskeyService.region("2001:db8:0:1:2:3:4:5"));
        for (String ownedByTheProxyOrNobody : new String[]{"127.0.0.1", "::1", "10.1.2.3", "192.168.1.5", "172.16.0.9", "169.254.1.1",
                "100.64.0.1", "100.127.255.255", "fd00::1", "fe80::1", "0.0.0.0", "224.0.0.1", "unknown", "", null, "not an address",
                "example.com", "1.2.3.4.5", "x".repeat(60)}) {
            assertNull(PasskeyService.region(ownedByTheProxyOrNobody), String.valueOf(ownedByTheProxyOrNobody));
        }
    }
}
