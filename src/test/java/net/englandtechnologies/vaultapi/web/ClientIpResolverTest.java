package net.englandtechnologies.vaultapi.web;

import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Behind a Cloudflare tunnel every request comes from the tunnel process. The real address may be
 * read from the header only when the peer is a configured proxy; a direct client must never be able
 * to choose its own address.
 */
class ClientIpResolverTest {

    private static ClientIpResolver resolver(String... trusted) {
        return new ClientIpResolver(new VaultProperties(null, null, null, null, null, null, null,
                new VaultProperties.Proxy(List.of(trusted), "CF-Connecting-IP"), null, null, null));
    }

    private static MockHttpServletRequest request(String peer, String... headerValues) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setRemoteAddr(peer);
        for (String v : headerValues) {
            r.addHeader("CF-Connecting-IP", v);
        }
        return r;
    }

    @Test
    void withNothingTrustedThePeerAddressIsUsed() {
        assertEquals("203.0.113.9", resolver().of(request("203.0.113.9", "1.2.3.4")));
    }

    @Test
    void aTrustedPeerMayNameTheRealClient() {
        assertEquals("198.51.100.7", resolver("127.0.0.1").of(request("127.0.0.1", "198.51.100.7")));
    }

    @Test
    void anUntrustedPeerCannotForgeTheHeader() {
        assertEquals("203.0.113.9", resolver("127.0.0.1").of(request("203.0.113.9", "1.2.3.4")));
    }

    @Test
    void ipv6PeersAndClientsAreSupported() {
        assertEquals("2001:db8:0:0:0:0:0:1", resolver("::1").of(request("0:0:0:0:0:0:0:1", "2001:db8::1")));
    }

    @Test
    void cidrRangesAreSupported() {
        ClientIpResolver r = resolver("10.0.0.0/8");
        assertEquals("198.51.100.7", r.of(request("10.20.30.40", "198.51.100.7")));
        assertEquals("11.0.0.1", r.of(request("11.0.0.1", "198.51.100.7")));
    }

    @Test
    void aMissingOrRepeatedHeaderFallsBackToThePeer() {
        ClientIpResolver r = resolver("127.0.0.1");
        assertEquals("127.0.0.1", r.of(request("127.0.0.1")));
        assertEquals("127.0.0.1", r.of(request("127.0.0.1", "1.1.1.1", "2.2.2.2")));
    }

    @Test
    void aHeaderThatIsNotALiteralAddressIsIgnored() {
        ClientIpResolver r = resolver("127.0.0.1");
        for (String bad : new String[]{"evil.example.com", "1.2.3", "1.2.3.4.5", "999.1.1.1", "1.2.3.4, 5.6.7.8", "", "::gggg", "1.2.3.4\r\nX: y"}) {
            assertEquals("127.0.0.1", r.of(request("127.0.0.1", bad)), bad);
        }
    }

    @Test
    void aBadConfigurationEntryStopsStartup() {
        assertThrows(IllegalArgumentException.class, () -> resolver("not-an-ip"));
        assertThrows(IllegalArgumentException.class, () -> resolver("10.0.0.0/40"));
        assertThrows(IllegalArgumentException.class, () -> resolver("10.0.0.0/x"));
    }
}
