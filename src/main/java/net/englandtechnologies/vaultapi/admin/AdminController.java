package net.englandtechnologies.vaultapi.admin;

import jakarta.servlet.http.HttpServletRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.AccessResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.AccessUpdateRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.AdminListResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.ChangeUsernameRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.RegistrationModeRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.CreatePermissionRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.CreateTemplateRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.TemplateListResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.UserTemplatesRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.PermissionResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.DeletionRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.MessagesResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.OkResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.PasswordPolicy;
import net.englandtechnologies.vaultapi.admin.AdminDtos.PasswordPolicyResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.SwitchUserRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.UpdateUserRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.UserListResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.UsernameResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.LoginResponse;
import net.englandtechnologies.vaultapi.web.ClientIpResolver;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Administration endpoints. Every one needs a session; what each needs beyond that is described
 * on {@link AdminService}. There is still no generic query endpoint.
 */
@RestController
@RequestMapping("/v1")
public class AdminController {

    private static final String AUTH = HttpHeaders.AUTHORIZATION;

    private final AdminService service;
    private final ClientIpResolver clientIp;

    public AdminController(AdminService service, ClientIpResolver clientIp) {
        this.service = service;
        this.clientIp = clientIp;
    }

    @GetMapping("/admin/users")
    public UserListResponse listUsers(@RequestHeader(value = AUTH, required = false) String a,
                                      @org.springframework.web.bind.annotation.RequestParam(value = "authScheme", required = false) String authScheme,
                                      HttpServletRequest r) {
        return service.listUsers(a, authScheme, clientIp.of(r));
    }

    @PutMapping("/admin/users/{id}/mfa-requirement")
    public OkResponse mfaRequirement(@RequestHeader(value = AUTH, required = false) String a, @PathVariable("id") String id,
                                     @RequestBody AdminDtos.MfaRequirementRequest body, HttpServletRequest r) {
        return service.setMfaRequirement(a, id, body, clientIp.of(r));
    }

    @GetMapping("/system/mfa-policy")
    public AdminDtos.MfaPolicyResponse getMfaPolicy(@RequestHeader(value = AUTH, required = false) String a, HttpServletRequest r) {
        return service.getMfaPolicy(a, clientIp.of(r));
    }

    @PutMapping("/system/mfa-policy")
    public OkResponse setMfaPolicy(@RequestHeader(value = AUTH, required = false) String a,
                                   @RequestBody AdminDtos.MfaPolicyRequest body, HttpServletRequest r) {
        return service.setMfaPolicy(a, body, clientIp.of(r));
    }

    @PostMapping("/admin/users/{id}/mfa-reset")
    public OkResponse resetMfa(@RequestHeader(value = AUTH, required = false) String a, @PathVariable("id") String id,
                               HttpServletRequest r) {
        return service.resetMfa(a, id, clientIp.of(r));
    }

    @PatchMapping("/admin/users/{id}")
    public OkResponse updateUser(@RequestHeader(value = AUTH, required = false) String a, @PathVariable String id,
                                 @RequestBody UpdateUserRequest body, HttpServletRequest r) {
        return service.updateUser(a, id, body, clientIp.of(r));
    }

    @DeleteMapping("/admin/users/{id}")
    public OkResponse deleteUser(@RequestHeader(value = AUTH, required = false) String a, @PathVariable String id,
                                 HttpServletRequest r) {
        return service.deleteUser(a, id, clientIp.of(r));
    }

    @PostMapping("/auth/change-username")
    public UsernameResponse changeUsername(@RequestHeader(value = AUTH, required = false) String a,
                                           @RequestBody ChangeUsernameRequest body, HttpServletRequest r) {
        return service.changeUsername(a, body, clientIp.of(r));
    }

    @GetMapping("/admin/access/templates")
    public TemplateListResponse listTemplates(@RequestHeader(value = AUTH, required = false) String a, HttpServletRequest r) {
        return service.listTemplates(a, clientIp.of(r));
    }

    @PostMapping("/admin/access/templates")
    public OkResponse createTemplate(@RequestHeader(value = AUTH, required = false) String a,
                                     @RequestBody CreateTemplateRequest body, HttpServletRequest r) {
        return service.createTemplate(a, body, clientIp.of(r));
    }

    @DeleteMapping("/admin/access/templates/{name}")
    public OkResponse deleteTemplate(@RequestHeader(value = AUTH, required = false) String a,
                                     @PathVariable String name, HttpServletRequest r) {
        return service.deleteTemplate(a, name, clientIp.of(r));
    }

    @PutMapping("/admin/access/users/{id}/templates")
    public OkResponse setUserTemplates(@RequestHeader(value = AUTH, required = false) String a, @PathVariable String id,
                                       @RequestBody UserTemplatesRequest body, HttpServletRequest r) {
        return service.setUserTemplates(a, id, body, clientIp.of(r));
    }

    @GetMapping("/admin/access/templates/{name}")
    public AccessResponse templateAccess(@RequestHeader(value = AUTH, required = false) String a,
                                         @PathVariable String name, HttpServletRequest r) {
        return service.templateAccess(a, name, clientIp.of(r));
    }

    @PutMapping("/admin/access/templates/{name}")
    public OkResponse setTemplateAccess(@RequestHeader(value = AUTH, required = false) String a,
                                        @PathVariable String name, @RequestBody AccessUpdateRequest body,
                                        HttpServletRequest r) {
        return service.setTemplateAccess(a, name, body, clientIp.of(r));
    }

    @GetMapping("/admin/access/users/{id}")
    public AccessResponse userAccess(@RequestHeader(value = AUTH, required = false) String a, @PathVariable String id,
                                     HttpServletRequest r) {
        return service.userAccess(a, id, clientIp.of(r));
    }

    @PutMapping("/admin/access/users/{id}")
    public OkResponse setUserAccess(@RequestHeader(value = AUTH, required = false) String a, @PathVariable String id,
                                    @RequestBody AccessUpdateRequest body, HttpServletRequest r) {
        return service.setUserAccess(a, id, body, clientIp.of(r));
    }

    @PostMapping("/admin/access/permissions")
    public PermissionResponse createPermission(@RequestHeader(value = AUTH, required = false) String a,
                                               @RequestBody CreatePermissionRequest body, HttpServletRequest r) {
        return service.createPermission(a, body, clientIp.of(r));
    }

    @DeleteMapping("/admin/access/permissions/{action}")
    public OkResponse deletePermission(@RequestHeader(value = AUTH, required = false) String a,
                                       @PathVariable String action, HttpServletRequest r) {
        return service.deletePermission(a, action, clientIp.of(r));
    }

    @GetMapping("/system/policy")
    public PasswordPolicyResponse getPolicy(@RequestHeader(value = AUTH, required = false) String a, HttpServletRequest r) {
        return service.getPolicy(a, clientIp.of(r));
    }

    @PutMapping("/system/policy")
    public OkResponse setPolicy(@RequestHeader(value = AUTH, required = false) String a,
                                @RequestBody PasswordPolicy body, HttpServletRequest r) {
        return service.setPolicy(a, body, clientIp.of(r));
    }

    @PutMapping("/system/registration")
    public OkResponse setRegistrationMode(@RequestHeader(value = AUTH, required = false) String a,
                                          @RequestBody RegistrationModeRequest body, HttpServletRequest r) {
        return service.setRegistrationMode(a, body, clientIp.of(r));
    }

    @PostMapping("/admin/switch-user")
    public LoginResponse switchUser(@RequestHeader(value = AUTH, required = false) String a,
                                    @RequestBody SwitchUserRequest body, HttpServletRequest r) {
        return service.switchUser(a, body, clientIp.of(r));
    }

    @GetMapping("/account/admins")
    public AdminListResponse admins(@RequestHeader(value = AUTH, required = false) String a, HttpServletRequest r) {
        return service.admins(a, clientIp.of(r));
    }

    @PostMapping("/account/deletion-request")
    public OkResponse requestDeletion(@RequestHeader(value = AUTH, required = false) String a,
                                      @RequestBody(required = false) DeletionRequest body, HttpServletRequest r) {
        return service.requestDeletion(a, body, clientIp.of(r));
    }

    @PostMapping("/account/messages/take")
    public MessagesResponse takeMessages(@RequestHeader(value = AUTH, required = false) String a, HttpServletRequest r) {
        return service.takeMessages(a, clientIp.of(r));
    }
}
