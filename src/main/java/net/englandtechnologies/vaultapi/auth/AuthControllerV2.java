package net.englandtechnologies.vaultapi.auth;

import jakarta.servlet.http.HttpServletRequest;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.BeginRequest;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.BeginResponse;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.LoginRequest;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.UpgradeRequest;
import net.englandtechnologies.vaultapi.accounts.AccountDtos;
import net.englandtechnologies.vaultapi.accounts.AccountService;
import net.englandtechnologies.vaultapi.auth.LoginV2Dtos.UpgradeResponse;
import net.englandtechnologies.vaultapi.web.ClientIpResolver;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The HTTP surface of the v2 login. Like {@link AuthController}, the client address comes from {@link ClientIpResolver} and
 * never from {@code X-Forwarded-For}. The v1 endpoints are untouched and keep working.
 *
 * <p>Every body is read with {@link V2Json}, the strict reader: a repeated key, an unknown field, trailing data or an empty body
 * is a {@code 400}.</p>
 */
@RestController
@RequestMapping("/v2")
public class AuthControllerV2 {

    private final LoginV2Service login;
    private final UpgradeService upgrade;
    private final V2Json json;
    private final ClientIpResolver clientIp;
    private final AccountService accounts;

    public AuthControllerV2(LoginV2Service login, UpgradeService upgrade, V2Json json, ClientIpResolver clientIp,
                            AccountService accounts) {
        this.accounts = accounts;
        this.login = login;
        this.upgrade = upgrade;
        this.json = json;
        this.clientIp = clientIp;
    }

    @PostMapping(value = "/auth/begin", consumes = MediaType.APPLICATION_JSON_VALUE)
    public BeginResponse begin(@RequestBody String body, HttpServletRequest request) {
        return login.begin(json.read(body, BeginRequest.class), clientIp.of(request));
    }

    @PostMapping(value = "/auth/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    public AuthDtos.LoginOutcome login(@RequestBody String body, HttpServletRequest request) {
        return login.login(json.read(body, LoginRequest.class), clientIp.of(request));
    }

    /** A challenge for proving the password again, for the signed-in account. No body. */
    @PostMapping("/auth/reauth/begin")
    public BeginResponse reauthBegin(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                     HttpServletRequest request) {
        return login.beginForSession(authorization, ExchangePurpose.REAUTH, clientIp.of(request));
    }

    /** A challenge for registering a v2 key, for the signed-in account. No body. */
    @PostMapping("/auth/upgrade/begin")
    public BeginResponse upgradeBegin(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                      HttpServletRequest request) {
        return login.beginForSession(authorization, ExchangePurpose.UPGRADE, clientIp.of(request));
    }

    @PostMapping(value = "/auth/upgrade", consumes = MediaType.APPLICATION_JSON_VALUE)
    public UpgradeResponse upgrade(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                   @RequestBody String body, HttpServletRequest request) {
        return upgrade.upgrade(authorization, json.read(body, UpgradeRequest.class), clientIp.of(request));
    }

    /** A challenge for creating an account with this name. Public. */
    @PostMapping(value = "/auth/register/begin", consumes = MediaType.APPLICATION_JSON_VALUE)
    public LoginV2Dtos.RegisterBeginResponse registerBegin(@RequestBody String body, HttpServletRequest request) {
        return accounts.beginRegistration(json.read(body, LoginV2Dtos.RegisterBeginRequest.class), clientIp.of(request));
    }

    /** Creates an account that signs in with the v2 login from the start, when self-registration is open. Public. */
    @PostMapping(value = "/auth/register", consumes = MediaType.APPLICATION_JSON_VALUE)
    public AccountDtos.RegisterResponse register(@RequestBody String body, HttpServletRequest request) {
        return accounts.registerV2(json.read(body, LoginV2Dtos.RegisterRequest.class), clientIp.of(request));
    }

    /** An administrator creates a user or an admin that signs in with the v2 login from the start. */
    @PostMapping(value = "/users", consumes = MediaType.APPLICATION_JSON_VALUE)
    public AccountDtos.CreatedUserResponse createUser(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestBody String body, HttpServletRequest request) {
        return accounts.createUserV2(authorization, json.read(body, LoginV2Dtos.CreateUserRequest.class), clientIp.of(request));
    }
}
