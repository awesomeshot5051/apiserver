package net.englandtechnologies.vaultapi.web;

import jakarta.servlet.http.HttpServletRequest;
import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Decides which address counts as "the client" for rate limits, lockout audit rows and sessions.
 *
 * <p>Default: the TCP peer ({@code getRemoteAddr}). Headers such as {@code X-Forwarded-For} are
 * never used.</p>
 *
 * <p>Behind a Cloudflare tunnel every request arrives from the tunnel process (for example
 * 127.0.0.1), so the peer address would be the same for every user and one user's failed logins
 * would count against everybody. To avoid that, when the peer is listed in
 * {@code vault.proxy.trusted-addresses}, the single {@code CF-Connecting-IP} header is believed
 * instead. A peer that is not listed can send any header it likes and it is ignored, so direct
 * clients cannot forge an address. The header value must be exactly one literal IP address
 * (no host names, so no DNS lookups); anything else falls back to the peer address.</p>
 */
@Component
public class ClientIpResolver {

    private static final Logger log = LoggerFactory.getLogger(ClientIpResolver.class);
    private static final Pattern IPV4 = Pattern.compile("(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})");
    private static final Pattern IPV6_CHARS = Pattern.compile("[0-9a-fA-F:.]{2,45}");

    private record Range(byte[] network, int prefixBits) {
    }

    private final List<Range> trusted;
    private final String header;

    public ClientIpResolver(VaultProperties properties) {
        this.header = properties.proxy().clientIpHeader();
        List<Range> ranges = new ArrayList<>();
        for (String entry : properties.proxy().trustedAddresses()) {
            ranges.add(parseRange(entry.trim()));
        }
        this.trusted = List.copyOf(ranges);
        if (!trusted.isEmpty()) {
            log.info("Trusting the {} header from {} configured proxy address(es)", header, trusted.size());
        }
    }

    /**
     * @return the client address text: the real address from the trusted header when the peer is
     * a trusted proxy and sent exactly one valid value, otherwise the peer address
     */
    public String of(HttpServletRequest request) {
        String peer = request.getRemoteAddr();
        if (trusted.isEmpty() || !isTrusted(peer)) {
            return peer;
        }
        List<String> values = Collections.list(request.getHeaders(header));
        if (values.size() != 1) {
            return peer;
        }
        InetAddress claimed = parseLiteral(values.getFirst().trim());
        return claimed == null ? peer : claimed.getHostAddress();
    }

    private boolean isTrusted(String peer) {
        InetAddress address = parseLiteral(peer);
        if (address == null) {
            return false;
        }
        byte[] bytes = address.getAddress();
        for (Range range : trusted) {
            if (range.network().length == bytes.length && matches(bytes, range)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matches(byte[] address, Range range) {
        int full = range.prefixBits() / 8;
        for (int i = 0; i < full; i++) {
            if (address[i] != range.network()[i]) {
                return false;
            }
        }
        int rest = range.prefixBits() % 8;
        if (rest == 0) {
            return true;
        }
        int mask = (0xFF << (8 - rest)) & 0xFF;
        return (address[full] & mask) == (range.network()[full] & mask);
    }

    private static Range parseRange(String entry) {
        String addressPart = entry;
        Integer prefix = null;
        int slash = entry.indexOf('/');
        if (slash >= 0) {
            addressPart = entry.substring(0, slash);
            try {
                prefix = Integer.parseInt(entry.substring(slash + 1));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("vault.proxy.trusted-addresses has an invalid entry: " + entry);
            }
        }
        InetAddress address = parseLiteral(addressPart);
        if (address == null) {
            throw new IllegalArgumentException("vault.proxy.trusted-addresses has an invalid entry: " + entry);
        }
        int bits = address.getAddress().length * 8;
        int effective = prefix == null ? bits : prefix;
        if (effective < 0 || effective > bits) {
            throw new IllegalArgumentException("vault.proxy.trusted-addresses has an invalid prefix: " + entry);
        }
        return new Range(address.getAddress(), effective);
    }

    /**
     * Parses a literal IPv4 or IPv6 address. Never performs a DNS lookup: text that is not a
     * numeric literal is rejected before the JDK sees it.
     *
     * @return the address, or null if the text is not a literal address
     */
    static InetAddress parseLiteral(String text) {
        if (text == null) {
            return null;
        }
        boolean v4 = false;
        var m = IPV4.matcher(text);
        if (m.matches()) {
            for (int i = 1; i <= 4; i++) {
                if (Integer.parseInt(m.group(i)) > 255) {
                    return null;
                }
            }
            v4 = true;
        }
        if (!v4 && !(text.indexOf(':') >= 0 && IPV6_CHARS.matcher(text).matches())) {
            return null;
        }
        try {
            return InetAddress.getByName(text);
        } catch (UnknownHostException e) {
            return null;
        }
    }
}
