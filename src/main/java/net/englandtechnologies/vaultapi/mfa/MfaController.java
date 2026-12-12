package net.englandtechnologies.vaultapi.mfa;

import jakarta.servlet.http.HttpServletRequest;
import net.englandtechnologies.vaultapi.auth.AuthDtos.OkResponse;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.CeremonyPollRequest;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.CeremonyResponse;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.CodeRequest;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.EmailChangeRequest;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.MfaPollRequest;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.MfaTokenRequest;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.MfaVerifyRequest;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.PasskeyBeginRequest;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.PasskeyDeleteRequest;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.PasskeyPollResponse;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.ReauthRequest;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.RecoveryCodesResponse;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.SecurityStatusResponse;
import net.englandtechnologies.vaultapi.mfa.MfaDtos.TotpBeginResponse;
import net.englandtechnologies.vaultapi.email.EmailService;
import net.englandtechnologies.vaultapi.web.ClientIpResolver;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Second factors and the email address. Sign-in endpoints are public (they carry the MFA token from the
 * first step); everything under {@code /account} needs a session. See docs/API.md, section 10.
 */
@RestController
@RequestMapping("/v1")
public class MfaController {

    private final MfaService mfa;
    private final EmailService email;
    private final ClientIpResolver clientIp;

    public MfaController(MfaService mfa, EmailService email, ClientIpResolver clientIp) {
        this.mfa = mfa;
        this.email = email;
        this.clientIp = clientIp;
    }

    // ------------------------------------------------------------------ second step of signing in

    @PostMapping("/auth/mfa/verify")
    public Object verify(@RequestBody MfaVerifyRequest body, HttpServletRequest request) {
        return mfa.verifyLogin(body.mfaToken(), body.method(), body.code(), clientIp.of(request));
    }

    @PostMapping("/auth/mfa/passkey/start")
    public CeremonyResponse passkeyStart(@RequestBody MfaTokenRequest body, HttpServletRequest request) {
        return mfa.startPasskeyLogin(body.mfaToken(), clientIp.of(request));
    }

    @PostMapping("/auth/mfa/passkey/poll")
    public Object passkeyPoll(@RequestBody MfaPollRequest body, HttpServletRequest request) {
        return mfa.pollPasskeyLogin(body.mfaToken(), body.ceremonyId(), clientIp.of(request));
    }

    @PostMapping("/auth/passkey/start")
    public MfaDtos.PasswordlessStartResponse passwordlessStart(HttpServletRequest request) {
        return mfa.startPasswordless(clientIp.of(request));
    }

    @PostMapping("/auth/passkey/poll")
    public Object passwordlessPoll(@RequestBody MfaDtos.PasswordlessPollRequest body, HttpServletRequest request) {
        return mfa.pollPasswordless(body.ceremonyId(), body.pollToken(), clientIp.of(request));
    }

    // ------------------------------------------------------------------ managing, signed in

    @PostMapping("/account/mfa/passwordless")
    public OkResponse passwordless(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                   @RequestBody MfaDtos.PasswordlessRequest body, HttpServletRequest request) {
        return mfa.setPasswordless(authorization, body, clientIp.of(request));
    }

    @GetMapping("/account/security")
    public SecurityStatusResponse status(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                         HttpServletRequest request) {
        return mfa.status(authorization, clientIp.of(request));
    }

    @PostMapping("/account/mfa/totp/begin")
    public TotpBeginResponse totpBegin(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                       @RequestBody ReauthRequest body, HttpServletRequest request) {
        return mfa.beginTotp(authorization, body, clientIp.of(request));
    }

    @PostMapping("/account/mfa/totp/confirm")
    public RecoveryCodesResponse totpConfirm(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                             @RequestBody CodeRequest body, HttpServletRequest request) {
        return mfa.confirmTotp(authorization, body, clientIp.of(request));
    }

    @PostMapping("/account/mfa/totp/disable")
    public OkResponse totpDisable(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                  @RequestBody ReauthRequest body, HttpServletRequest request) {
        return mfa.disableTotp(authorization, body, clientIp.of(request));
    }

    @PostMapping("/account/mfa/recovery-codes")
    public RecoveryCodesResponse recoveryCodes(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                               @RequestBody ReauthRequest body, HttpServletRequest request) {
        return mfa.newRecoveryCodes(authorization, body, clientIp.of(request));
    }

    @PostMapping("/account/mfa/passkeys/begin")
    public CeremonyResponse passkeyBegin(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                         @RequestBody PasskeyBeginRequest body, HttpServletRequest request) {
        return mfa.beginPasskey(authorization, body, clientIp.of(request));
    }

    @PostMapping("/account/mfa/passkeys/poll")
    public PasskeyPollResponse passkeyPollRegistration(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                                       @RequestBody CeremonyPollRequest body, HttpServletRequest request) {
        return mfa.pollPasskey(authorization, body, clientIp.of(request));
    }

    @PostMapping("/account/mfa/passkeys/{id}/delete")
    public OkResponse passkeyDelete(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                    @PathVariable("id") String id, @RequestBody PasskeyDeleteRequest body,
                                    HttpServletRequest request) {
        return mfa.deletePasskey(authorization, id, body, clientIp.of(request));
    }

    // ------------------------------------------------------------------ email

    @PostMapping("/account/email/change")
    public OkResponse emailChange(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                  @RequestBody EmailChangeRequest body, HttpServletRequest request) {
        return email.change(authorization, body, clientIp.of(request));
    }

    @PostMapping("/account/email/send-code")
    public OkResponse emailSendCode(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                    HttpServletRequest request) {
        return email.sendCode(authorization, clientIp.of(request));
    }

    @PostMapping("/account/email/verify")
    public OkResponse emailVerify(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                  @RequestBody CodeRequest body, HttpServletRequest request) {
        return email.verify(authorization, body, clientIp.of(request));
    }
}
