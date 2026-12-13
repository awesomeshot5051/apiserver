package net.englandtechnologies.vaultapi.accounts;

import jakarta.servlet.http.HttpServletRequest;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.ChangePasswordRequest;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.ChangePasswordResponse;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.CreateUserRequest;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.CreatedUserResponse;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.KdfDefaultsResponse;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.OkResponse;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.RegisterRequest;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.RegisterResponse;
import net.englandtechnologies.vaultapi.accounts.AccountDtos.RegistrationStatusResponse;
import net.englandtechnologies.vaultapi.web.ClientIpResolver;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Account creation. The client address comes from {@link ClientIpResolver}. There is no public way to
 * create an account: the SuperAdmin is created on the server with the {@code create-superadmin}
 * command, and every other account is created by a signed-in user with the right to do so.
 */
@RestController
@RequestMapping("/v1")
public class AccountController {

    private final AccountService accounts;
    private final ClientIpResolver clientIp;

    public AccountController(AccountService accounts, ClientIpResolver clientIp) {
        this.accounts = accounts;
        this.clientIp = clientIp;
    }

    /**
     * Argon2 parameters for a new account. Public (prelogin shows the same values).
     */
    @GetMapping("/kdf/defaults")
    public KdfDefaultsResponse kdfDefaults(HttpServletRequest request) {
        return accounts.kdfDefaults(clientIp.of(request));
    }

    /**
     * Creates a user or an admin. Needs a session and the {@code users.create} action; creating
     * an admin also needs an admin or SuperAdmin caller.
     */
    @PostMapping("/users")
    public CreatedUserResponse createUser(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestBody CreateUserRequest body, HttpServletRequest request) {
        return accounts.createUser(authorization, body, clientIp.of(request));
    }

    /**
     * Changes the signed-in user's own password. Needs the current password's auth key.
     */
    @PostMapping("/auth/change-password")
    public ChangePasswordResponse changePassword(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestBody ChangePasswordRequest body, HttpServletRequest request) {
        return accounts.changePassword(authorization, body, clientIp.of(request));
    }

    /**
     * Is self-registration open, and what password policy applies? Public.
     */
    @GetMapping("/registration/status")
    public RegistrationStatusResponse registrationStatus(HttpServletRequest request) {
        return accounts.registrationStatus(clientIp.of(request));
    }

    /**
     * Creates an account for someone who has none, if the SuperAdmin allows it. Public.
     */
    @PostMapping("/register")
    public RegisterResponse register(@RequestBody RegisterRequest body, HttpServletRequest request) {
        return accounts.register(body, clientIp.of(request));
    }
}
