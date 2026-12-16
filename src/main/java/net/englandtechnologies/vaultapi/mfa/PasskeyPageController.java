package net.englandtechnologies.vaultapi.mfa;

import jakarta.servlet.http.HttpServletRequest;
import net.englandtechnologies.vaultapi.auth.RateLimiters;
import net.englandtechnologies.vaultapi.auth.SlidingWindowLimiter;
import net.englandtechnologies.vaultapi.web.ApiException;
import net.englandtechnologies.vaultapi.web.ClientIpResolver;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StreamUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;

/**
 * The web page a passkey step happens on. The desktop app opens the ceremony's address in the person's
 * browser, because only a browser can reach the platform's passkey store. The page and its script are fixed
 * files; the ceremony id in the address is the only thing that selects what happens, and it is a secret
 * that works once, for five minutes.
 */
@RestController
@RequestMapping("/v1/web")
public class PasskeyPageController {

    private static final String CSP = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; "
            + "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    private final PasskeyService passkeys;
    private final RateLimiters limiters;
    private final ClientIpResolver clientIp;
    private final Clock clock;
    private final String html;
    private final String script;

    public PasskeyPageController(PasskeyService passkeys, RateLimiters limiters, ClientIpResolver clientIp, Clock clock) {
        this.passkeys = passkeys;
        this.limiters = limiters;
        this.clientIp = clientIp;
        this.clock = clock;
        this.html = read("web/passkey.html");
        this.script = read("web/passkey.js");
    }

    @GetMapping(value = "/passkey/{id}", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> page(@PathVariable("id") String id, HttpServletRequest request) {
        throttle(request);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .header("Content-Security-Policy", CSP).header("Referrer-Policy", "no-referrer")
                .contentType(new MediaType("text", "html", StandardCharsets.UTF_8)).body(html);
    }

    @GetMapping(value = "/passkey.js", produces = "text/javascript")
    public ResponseEntity<String> script(HttpServletRequest request) {
        throttle(request);
        return ResponseEntity.ok().header("Content-Security-Policy", CSP)
                .contentType(new MediaType("text", "javascript", StandardCharsets.UTF_8)).body(script);
    }

    @GetMapping(value = "/passkey/{id}/options", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> options(@PathVariable("id") String id, HttpServletRequest request) {
        throttle(request);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(passkeys.optionsFor(id, now()));
    }

    @GetMapping(value = "/passkey/{id}/details", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<PasskeyService.ApprovalDetails> details(@PathVariable("id") String id, HttpServletRequest request) {
        throttle(request);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(passkeys.details(id, now()));
    }

    /** The approver types the code the app shows. Needed before a passkey sign-in alone gives out its options. */
    @PostMapping(value = "/passkey/{id}/code", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> code(@PathVariable("id") String id, @RequestBody CodeRequest body, HttpServletRequest request) {
        throttle(request);
        passkeys.verifyCode(id, body == null ? null : body.code(), RateLimiters.limiterKey(clientIp.of(request)), now());
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body("{\"ok\":true}");
    }

    public record CodeRequest(String code) {
    }

    @PostMapping(value = "/passkey/{id}/finish", consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> finish(@PathVariable("id") String id, @RequestBody String credential,
                                         HttpServletRequest request) {
        throttle(request);
        PasskeyService.FinishResult result = passkeys.finish(id, credential, now());
        String body = result.confirm()
                ? "{\"ok\":true,\"confirm\":true,\"username\":\"" + jsonText(result.username()) + "\"}"
                : "{\"ok\":true}";
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /** The approver has seen which account it is and confirms: only now does the app's poll return the session. */
    @PostMapping(value = "/passkey/{id}/confirm", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> confirm(@PathVariable("id") String id, HttpServletRequest request) {
        throttle(request);
        passkeys.confirm(id, now());
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body("{\"ok\":true}");
    }

    private static String jsonText(String text) {
        StringBuilder out = new StringBuilder();
        for (char c : text.toCharArray()) {
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < 0x20) {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    private void throttle(HttpServletRequest request) {
        SlidingWindowLimiter.Decision d = limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(clientIp.of(request)));
        if (!d.allowed()) {
            throw ApiException.rateLimited(d.retryAfterSeconds());
        }
    }

    private LocalDateTime now() {
        return LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
    }

    private static String read(String path) {
        try {
            return StreamUtils.copyToString(new ClassPathResource(path).getInputStream(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
