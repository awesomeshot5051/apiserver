package net.englandtechnologies.vaultapi.auth;

import jakarta.servlet.http.HttpServletRequest;
import net.englandtechnologies.vaultapi.auth.AuthDtos.HealthResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.KeepaliveResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.LoginRequest;
import net.englandtechnologies.vaultapi.auth.AuthDtos.LoginResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.OkResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.PreloginRequest;
import net.englandtechnologies.vaultapi.auth.AuthDtos.PreloginResponse;
import net.englandtechnologies.vaultapi.web.ApiException;
import net.englandtechnologies.vaultapi.web.ClientIpResolver;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The HTTP surface of the API. There is no generic query or procedure endpoint: every call is
 * one of these typed operations.
 *
 * <p>The client address comes from {@link ClientIpResolver}: the TCP peer, or the real address from
 * the tunnel's header when the peer is a configured trusted proxy. {@code X-Forwarded-For} is never used.</p>
 */
@RestController
@RequestMapping("/v1")
public class AuthController {

    private final AuthService auth;
    private final JdbcClient jdbc;
    private final RateLimiters limiters;
    private final ClientIpResolver clientIp;

    public AuthController(AuthService auth, JdbcClient jdbc, RateLimiters limiters, ClientIpResolver clientIp) {
        this.auth = auth;
        this.jdbc = jdbc;
        this.limiters = limiters;
        this.clientIp = clientIp;
    }

    /**
     * Liveness and database reachability. Reveals nothing about accounts.
     */
    @GetMapping("/health")
    public ResponseEntity<HealthResponse> health(HttpServletRequest request) {
        SlidingWindowLimiter.Decision decision =
                limiters.healthPerIp.tryAcquire(RateLimiters.limiterKey(clientIp.of(request)));
        if (!decision.allowed()) {
            throw ApiException.rateLimited(decision.retryAfterSeconds());
        }
        try {
            jdbc.sql("SELECT 1").query(Integer.class).single();
            return ResponseEntity.ok(new HealthResponse("ONLINE"));
        } catch (RuntimeException e) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(new HealthResponse("FAILED"));
        }
    }

    @PostMapping("/auth/prelogin")
    public PreloginResponse prelogin(@RequestBody PreloginRequest body, HttpServletRequest request) {
        return auth.prelogin(body.username(), clientIp.of(request));
    }

    @PostMapping("/auth/login")
    public AuthDtos.LoginOutcome login(@RequestBody LoginRequest body, HttpServletRequest request) {
        return auth.login(body.username(), body.authKey(), clientIp.of(request));
    }

    @PostMapping("/auth/keepalive")
    public KeepaliveResponse keepalive(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                       HttpServletRequest request) {
        return auth.keepalive(authorization, clientIp.of(request));
    }

    @PostMapping("/auth/logout")
    public OkResponse logout(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                             HttpServletRequest request) {
        return auth.logout(authorization, clientIp.of(request));
    }
}
