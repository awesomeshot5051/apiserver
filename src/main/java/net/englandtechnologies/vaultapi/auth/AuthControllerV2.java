package net.englandtechnologies.vaultapi.auth;

import jakarta.servlet.http.HttpServletRequest;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.BeginRequest;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.BeginResponse;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.LoginRequest;
import net.englandtechnologies.vaultapi.web.ClientIpResolver;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The HTTP surface of the v2 login. Like {@link AuthController}, the client address comes from {@link ClientIpResolver}
 * and never from {@code X-Forwarded-For}. The v1 endpoints are untouched and keep working.
 */
@RestController
@RequestMapping("/v2")
public class AuthControllerV2 {

    private final LoginV2Service login;
    private final ClientIpResolver clientIp;

    public AuthControllerV2(LoginV2Service login, ClientIpResolver clientIp) {
        this.login = login;
        this.clientIp = clientIp;
    }

    @PostMapping("/auth/begin")
    public BeginResponse begin(@RequestBody BeginRequest body, HttpServletRequest request) {
        return login.begin(body, clientIp.of(request));
    }

    @PostMapping("/auth/login")
    public AuthDtos.LoginOutcome login(@RequestBody LoginRequest body, HttpServletRequest request) {
        return login.login(body, clientIp.of(request));
    }
}
