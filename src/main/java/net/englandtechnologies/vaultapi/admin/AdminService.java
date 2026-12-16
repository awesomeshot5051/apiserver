package net.englandtechnologies.vaultapi.admin;

import net.englandtechnologies.vaultapi.access.PolicyEngine;
import net.englandtechnologies.vaultapi.accounts.AccountRepository;
import net.englandtechnologies.vaultapi.accounts.Role;
import net.englandtechnologies.vaultapi.admin.AdminDtos.AccessEntry;
import net.englandtechnologies.vaultapi.admin.AdminDtos.MfaPolicyRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.MfaPolicyResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.MfaRequirementRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.AccessResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.AccessUpdateRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.AdminContact;
import net.englandtechnologies.vaultapi.admin.AdminDtos.AdminListResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.ChangeUsernameRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.RegistrationModeRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.CreatePermissionRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.CreateTemplateRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.TemplateListResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.TemplateRef;
import net.englandtechnologies.vaultapi.admin.AdminDtos.UserTemplatesRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.PermissionResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.DeletionRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.Message;
import net.englandtechnologies.vaultapi.admin.AdminDtos.MessagesResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.OkResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.PasswordPolicy;
import net.englandtechnologies.vaultapi.admin.AdminDtos.PasswordPolicyResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.SwitchUserRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.UpdateUserRequest;
import net.englandtechnologies.vaultapi.admin.AdminDtos.UserListResponse;
import net.englandtechnologies.vaultapi.admin.AdminDtos.UserSummary;
import net.englandtechnologies.vaultapi.admin.AdminDtos.UsernameResponse;
import net.englandtechnologies.vaultapi.auth.AttemptOutcome;
import net.englandtechnologies.vaultapi.auth.AuthDtos.LoginResponse;
import net.englandtechnologies.vaultapi.auth.AuthDtos.UserInfo;
import net.englandtechnologies.vaultapi.auth.AuthService;
import net.englandtechnologies.vaultapi.auth.ClientAddress;
import net.englandtechnologies.vaultapi.auth.LoginAttemptRepository;
import net.englandtechnologies.vaultapi.auth.RateLimiters;
import net.englandtechnologies.vaultapi.auth.ServerHasher;
import net.englandtechnologies.vaultapi.auth.ServerSecrets;
import net.englandtechnologies.vaultapi.auth.SessionRepository;
import net.englandtechnologies.vaultapi.auth.SlidingWindowLimiter;
import net.englandtechnologies.vaultapi.auth.UserRepository;
import net.englandtechnologies.vaultapi.auth.UserRow;
import net.englandtechnologies.vaultapi.auth.UsernameNormalizer;
import net.englandtechnologies.vaultapi.config.VaultProperties;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Administration: user management, access control, system settings, switch user and messages.
 *
 * <p>Every method follows the same order: rate limit, resolve the session, check the policy action
 * that governs the feature, check the role rules below, then validate the input. The client's
 * {@code allowedActions} hint is never trusted.</p>
 *
 * <p>Role rules (all enforced here):</p>
 * <ul>
 * <li>Nobody can modify, delete or switch to the SuperAdmin, and nobody can modify or delete themselves
 * through the user list (deleting yourself goes through a deletion request to an admin).</li>
 * <li>Only the SuperAdmin may demote, disable, delete or change the access of an <em>admin</em>.
 * Admins manage standard users, and may promote a standard user to admin (admins can create admins).</li>
 * <li>System settings, the admin template and switch user are SuperAdmin only, in addition to the
 * policy action. The admin template can never lose {@code can.access.manage}, so access control
 * cannot lock itself out.</li>
 * <li>A switched-user session cannot change credentials, rename, or switch again.</li>
 * </ul>
 */
@Service
public class AdminService {

    private static final Logger log = LoggerFactory.getLogger(AdminService.class);
    private static final String ACCESS_MANAGE_KEY = "can.access.manage";

    private final AuthService auth;
    private final PolicyEngine policies;
    private final AccountRepository accounts;
    private final AdminRepository admin;
    private final SystemSettingsRepository settings;
    private final UserRepository users;
    private final SessionRepository sessions;
    private final LoginAttemptRepository attempts;
    private final ServerHasher hasher;
    private final ServerSecrets secrets;
    private final RateLimiters limiters;
    private final VaultProperties.Session sessionConfig;
    private final TransactionTemplate tx;
    private final SecureRandom random;
    private final Clock clock;
    private final net.englandtechnologies.vaultapi.mfa.MfaService mfaService;
    private final net.englandtechnologies.vaultapi.auth.Reauthenticator reauth;

    public AdminService(AuthService auth, PolicyEngine policies, AccountRepository accounts, AdminRepository admin,
                        SystemSettingsRepository settings, UserRepository users, SessionRepository sessions,
                        LoginAttemptRepository attempts, ServerHasher hasher, ServerSecrets secrets,
                        RateLimiters limiters, VaultProperties properties, TransactionTemplate tx,
                        SecureRandom random, Clock clock,
                        net.englandtechnologies.vaultapi.mfa.MfaService mfaService,
                        net.englandtechnologies.vaultapi.auth.Reauthenticator reauth) {
        this.auth = auth;
        this.policies = policies;
        this.accounts = accounts;
        this.admin = admin;
        this.settings = settings;
        this.users = users;
        this.sessions = sessions;
        this.attempts = attempts;
        this.hasher = hasher;
        this.secrets = secrets;
        this.limiters = limiters;
        this.sessionConfig = properties.session();
        this.tx = tx;
        this.random = random;
        this.clock = clock;
        this.mfaService = mfaService;
        this.reauth = reauth;
    }

    // ------------------------------------------------------------------ caller

    private record Caller(String userId, AuthService.AuthenticatedSession session, Role role, Set<String> actions) {
        boolean can(String action) {
            return actions.contains(action);
        }

        boolean isSuperAdmin() {
            return role == Role.SUPERADMIN;
        }

        boolean isAdmin() {
            return role != Role.USER;
        }
    }

    private Caller caller(String authorization, String remoteAddress) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        AuthService.AuthenticatedSession session = auth.authenticateSession(authorization);
        return new Caller(session.userId(), session, accounts.roleOf(session.userId()),
                Set.copyOf(policies.allowedActions(session.userId())));
    }

    /**
     * Like {@link #caller} but without the second-factor rule. For the SuperAdmin's own switch that sets the rule:
     * a SuperAdmin who is required to have a second factor and has none must still be able to change it.
     */
    private Caller callerForSetup(String authorization, String remoteAddress) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        AuthService.AuthenticatedSession session = auth.authenticateForSecuritySetup(authorization);
        return new Caller(session.userId(), session, accounts.roleOf(session.userId()),
                Set.copyOf(policies.allowedActions(session.userId())));
    }

    private static void need(Caller c, String action) {
        if (!c.can(action)) {
            throw ApiException.forbidden();
        }
    }

    private static void needSuperAdmin(Caller c) {
        if (!c.isSuperAdmin()) {
            throw ApiException.forbidden();
        }
    }

    // ------------------------------------------------------------------ users

    /**
     * @param authScheme only the accounts on this login scheme ({@code V1}, {@code V2_PENDING} or {@code V2}), or null for all.
     *                   {@code V1} is the list of accounts that still sign in with the replayable auth key, which is who is left
     *                   to move before the v1 login is switched off.
     */
    public UserListResponse listUsers(String authorization, String authScheme, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "users.manage");
        if (authScheme != null && !java.util.Set.of("V1", "V2_PENDING", "V2").contains(authScheme)) {
            throw ApiException.badRequest();
        }
        boolean seeLogin = c.can("users.view_last_login");
        List<UserSummary> list = admin.listUsers().stream()
                .filter(u -> c.isSuperAdmin() || !"SUPERADMIN".equals(u.role()))
                .filter(u -> authScheme == null || authScheme.equals(u.authScheme()))
                .map(u -> seeLogin ? u : new UserSummary(u.id(), u.username(), u.displayName(), u.role(), u.status(), null, u.mfaRequired(), u.mfaEnabled(), u.authScheme()))
                .toList();
        return new UserListResponse(true, list);
    }

    public OkResponse updateUser(String authorization, String targetId, UpdateUserRequest body, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        if (body == null || (body.role() == null && body.status() == null)) {
            throw ApiException.badRequest();
        }
        UserSummary target = manageableTarget(c, targetId);
        LocalDateTime now = now();

        if (body.role() != null) {
            need(c, "users.manage");
            Role newRole = switch (body.role().toUpperCase()) {
                case "USER" -> Role.USER;
                case "ADMIN" -> Role.ADMIN;
                default -> throw ApiException.badRequest(); // SUPERADMIN can never be assigned
            };
            Role current = Role.valueOf(target.role());
            if (newRole != current) {
                if (newRole == Role.ADMIN && !c.isAdmin()) {
                    throw ApiException.forbidden();
                }
                if (newRole == Role.USER && !c.isSuperAdmin()) {
                    throw ApiException.forbidden(); // only the SuperAdmin demotes an admin
                }
                admin.setRoleTemplate(target.id(), newRole == Role.ADMIN ? "admin" : "user", c.userId(), now);
                log.info("Role of {} changed to {} by {}", target.username(), newRole, c.userId());
            }
        }
        if (body.status() != null) {
            need(c, "users.set_status");
            String status = switch (body.status().toUpperCase()) {
                case "ACTIVE" -> "ACTIVE";
                case "DISABLED" -> "DISABLED";
                default -> throw ApiException.badRequest();
            };
            if (!status.equals(target.status())) {
                admin.setStatus(target.id(), status, now);
                log.info("Status of {} changed to {} by {}", target.username(), status, c.userId());
            }
        }
        return new OkResponse(true);
    }

    /**
     * Removes every second factor of an account, for a person who lost their device and recovery codes.
     * Same protections as every other change to an account: not the SuperAdmin, not oneself, and an admin's
     * account is the SuperAdmin's to touch. The password stays, so the person signs in with it and sets up
     * their factors again. The SuperAdmin's own factors are reset on the server with the reset-mfa command.
     */
    public OkResponse resetMfa(String authorization, String targetId, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "users.manage");
        UserSummary target = manageableTarget(c, targetId);
        mfaService.resetFactors(target.id());
        log.info("Second factors of {} reset by {}", target.username(), c.userId());
        return new OkResponse(true);
    }

    /**
     * Requires (or stops requiring) a second factor of one account. The account can still sign in to set it up,
     * but the server refuses everything else until it has one. Same protections as every other change to an
     * account: not the SuperAdmin, not oneself, and an admin account is the SuperAdmin's to touch.
     */
    public OkResponse setMfaRequirement(String authorization, String targetId, MfaRequirementRequest body, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "users.manage");
        if (body == null || body.required() == null) {
            throw ApiException.badRequest();
        }
        UserSummary target = manageableTarget(c, targetId);
        admin.setMfaRequired(target.id(), body.required(), now());
        log.info("Second factor {} for {} by {}", body.required() ? "required" : "no longer required", target.username(), c.userId());
        return new OkResponse(true);
    }

    public MfaPolicyResponse getMfaPolicy(String authorization, String remoteAddress) {
        Caller c = callerForSetup(authorization, remoteAddress);
        need(c, "system.configure");
        needSuperAdmin(c);
        return new MfaPolicyResponse(true, settings.mfaRequiredFor(), settings.passkeyLoginAllowed());
    }

    /**
     * The SuperAdmin decides whose second factor is mandatory and whether passkey sign-in may replace the password.
     */
    public OkResponse setMfaPolicy(String authorization, MfaPolicyRequest body, String remoteAddress) {
        Caller c = callerForSetup(authorization, remoteAddress);
        need(c, "system.configure");
        needSuperAdmin(c);
        if (c.session().isImpersonated() || body == null || body.requiredFor() == null || body.passkeyLoginAllowed() == null
                || !SystemSettingsRepository.MFA_REQUIRED_FOR.contains(body.requiredFor())) {
            throw ApiException.badRequest();
        }
        settings.saveMfaSettings(body.requiredFor(), body.passkeyLoginAllowed(), c.userId(), now());
        log.warn("Second factor required for {} and passkey sign-in {} by {}", body.requiredFor(),
                body.passkeyLoginAllowed() ? "allowed" : "not allowed", c.userId());
        return new OkResponse(true);
    }

    public OkResponse deleteUser(String authorization, String targetId, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "users.delete");
        UserSummary target = manageableTarget(c, targetId);
        admin.deleteUser(target.id());
        log.info("Account {} deleted by {}", target.username(), c.userId());
        return new OkResponse(true);
    }

    /**
     * Finds the account an admin wants to change and applies the shared rules: it must exist, must
     * not be the SuperAdmin or the caller, and an admin account is the SuperAdmin's to touch.
     */
    private UserSummary manageableTarget(Caller c, String targetId) {
        if (c.session().isImpersonated()) {
            throw ApiException.forbidden();
        }
        UserSummary target = admin.findUser(targetId == null ? "" : targetId).orElseThrow(ApiException::badRequest);
        if ("SUPERADMIN".equals(target.role()) || target.id().equals(c.userId())) {
            throw ApiException.forbidden();
        }
        if ("ADMIN".equals(target.role()) && !c.isSuperAdmin()) {
            throw ApiException.forbidden();
        }
        return target;
    }

    public UsernameResponse changeUsername(String authorization, ChangeUsernameRequest body, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        if (c.session().isImpersonated()) {
            throw ApiException.forbidden();
        }
        need(c, "account.change_username");
        if (body == null) {
            throw ApiException.badRequest();
        }
        String username = UsernameNormalizer.normalize(body.newUsername()).orElseThrow(ApiException::badRequest);
        try {
            admin.renameUser(c.userId(), username, now());
        } catch (DuplicateKeyException e) {
            throw ApiException.usernameTaken();
        }
        log.info("User {} renamed to {}", c.userId(), username);
        return new UsernameResponse(true, username);
    }

    // ------------------------------------------------------------------ access control

    public TemplateListResponse listTemplates(String authorization, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "access.manage");
        List<TemplateRef> all = new java.util.ArrayList<>();
        all.add(new TemplateRef("user", false));
        all.add(new TemplateRef("admin", false));
        admin.customTemplateNames().forEach(n -> all.add(new TemplateRef(n, false)));
        return new TemplateListResponse(true, all);
    }

    public AccessResponse templateAccess(String authorization, String template, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "access.manage");
        String name = existingTemplate(template);
        List<AdminRepository.AttributeDef> defs = admin.booleanAttributes();
        List<AccessEntry> entries = AdminRepository.entries(defs, admin.templateGrants(name), Set.of());
        return new AccessResponse(true, name, entries, null);
    }

    /**
     * Sets what a template grants. The standard template needs the access permission; the admin
     * template and every custom set are the SuperAdmin's alone.
     */
    public OkResponse setTemplateAccess(String authorization, String template, AccessUpdateRequest body,
                                        String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "access.manage");
        if (c.session().isImpersonated()) {
            throw ApiException.forbidden();
        }
        String name = existingTemplate(template);
        if (!"user".equals(name)) {
            needSuperAdmin(c);
        }
        Set<String> managed = managedKeys();
        Set<String> granted = validKeys(body, managed);
        if ("admin".equals(name) && !granted.contains(ACCESS_MANAGE_KEY)) {
            throw ApiException.badRequest(); // access control must not be able to lock itself out
        }
        admin.replaceTemplateGrants(name, granted, managed);
        log.info("Template {} access changed by {}", name, c.userId());
        return new OkResponse(true);
    }

    private static final java.util.regex.Pattern TEMPLATE_NAME = java.util.regex.Pattern.compile("[A-Za-z][A-Za-z0-9 _-]{0,47}");
    private static final Set<String> RESERVED_TEMPLATE_NAMES = Set.of("user", "admin", "superadmin", "standard", "root");
    private static final int MAX_CUSTOM_TEMPLATES = 50;

    /**
     * Creates a named custom permission set with the given permissions (SuperAdmin only). A set can be
     * given to any standard user (or admin, by the SuperAdmin) alongside their normal role.
     */
    public OkResponse createTemplate(String authorization, CreateTemplateRequest body, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "access.manage");
        needSuperAdmin(c);
        if (c.session().isImpersonated() || body == null || body.name() == null) {
            throw ApiException.badRequest();
        }
        String name = body.name().trim().replaceAll(" {2,}", " ");
        if (!TEMPLATE_NAME.matcher(name).matches()) {
            throw ApiException.badRequest();
        }
        if (RESERVED_TEMPLATE_NAMES.contains(name.toLowerCase()) || admin.templateNameTakenIgnoringCase(name)) {
            throw ApiException.templateExists();
        }
        if (admin.customTemplateNames().size() >= MAX_CUSTOM_TEMPLATES) {
            throw ApiException.badRequest();
        }
        Set<String> granted = validKeys(new AccessUpdateRequest(body.granted()), managedKeys());
        admin.createTemplate(name, granted);
        log.info("Custom permission set '{}' created by {}", name, c.userId());
        return new OkResponse(true);
    }

    /**
     * Deletes a custom permission set and takes it away from every user (SuperAdmin only). The
     * standard and admin sets cannot be deleted.
     */
    public OkResponse deleteTemplate(String authorization, String name, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "access.manage");
        needSuperAdmin(c);
        if (c.session().isImpersonated() || name == null || !admin.deleteCustomTemplate(name)) {
            throw ApiException.badRequest();
        }
        log.info("Custom permission set '{}' deleted by {}", name, c.userId());
        return new OkResponse(true);
    }

    /**
     * Sets which custom permission sets a user has. Same rules as the user's access: nobody edits
     * the SuperAdmin or themselves, and only the SuperAdmin edits an admin.
     */
    public OkResponse setUserTemplates(String authorization, String targetId, UserTemplatesRequest body,
                                       String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "access.manage");
        UserSummary target = accessTarget(c, targetId);
        if (body == null || body.templates() == null) {
            throw ApiException.badRequest();
        }
        Set<String> names = new HashSet<>(body.templates());
        if (!new HashSet<>(admin.customTemplateNames()).containsAll(names)) {
            throw ApiException.badRequest();
        }
        admin.setUserCustomTemplates(target.id(), names, c.userId(), now());
        log.info("Permission sets of {} changed by {}", target.username(), c.userId());
        return new OkResponse(true);
    }

    public AccessResponse userAccess(String authorization, String targetId, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "access.manage");
        UserSummary target = accessTarget(c, targetId);
        List<AdminRepository.AttributeDef> defs = admin.booleanAttributes();
        Set<String> fromTemplates = admin.grantsFromUserTemplates(target.id());
        Set<String> effective = new HashSet<>(fromTemplates);
        effective.addAll(admin.personalGrants(target.id()));
        effective.removeAll(admin.personalRevocations(target.id()));
        List<AccessEntry> entries = AdminRepository.entries(defs, effective, fromTemplates);
        return new AccessResponse(true, target.username(), entries, admin.customTemplatesFor(target.id()));
    }

    /**
     * Sets what the user can do. The request lists every permission the user should end up with; the
     * server stores only the difference to the user's templates, as personal grants (extra) and
     * personal revocations (taken away), so the templates stay the single source of truth.
     */
    public OkResponse setUserAccess(String authorization, String targetId, AccessUpdateRequest body,
                                    String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "access.manage");
        UserSummary target = accessTarget(c, targetId);
        Set<String> managed = managedKeys();
        Set<String> desired = validKeys(body, managed);
        admin.replacePersonalOverrides(target.id(), desired, managed, admin.grantsFromUserTemplates(target.id()),
                c.userId(), now());
        log.info("Access of {} changed by {}", target.username(), c.userId());
        return new OkResponse(true);
    }

    private UserSummary accessTarget(Caller c, String targetId) {
        if (c.session().isImpersonated()) {
            throw ApiException.forbidden();
        }
        UserSummary target = admin.findUser(targetId == null ? "" : targetId).orElseThrow(ApiException::badRequest);
        if ("SUPERADMIN".equals(target.role()) || target.id().equals(c.userId())) {
            throw ApiException.forbidden();
        }
        if ("ADMIN".equals(target.role()) && !c.isSuperAdmin()) {
            throw ApiException.forbidden();
        }
        return target;
    }

    private String existingTemplate(String template) {
        if (template != null && ("user".equals(template) || "admin".equals(template) || admin.templateExists(template))) {
            return template;
        }
        throw ApiException.badRequest();
    }

    private Set<String> managedKeys() {
        Set<String> keys = new HashSet<>();
        admin.booleanAttributes().forEach(d -> keys.add(d.key()));
        return keys;
    }

    private static Set<String> validKeys(AccessUpdateRequest body, Set<String> managed) {
        if (body == null || body.granted() == null) {
            throw ApiException.badRequest();
        }
        Set<String> granted = new HashSet<>(body.granted());
        if (!managed.containsAll(granted)) {
            throw ApiException.badRequest();
        }
        return granted;
    }

    // ------------------------------------------------------------------ custom permissions

    private static final java.util.regex.Pattern ACTION = java.util.regex.Pattern.compile(
            "[a-z][a-z0-9_]{0,23}(\\.[a-z][a-z0-9_]{0,23}){0,3}");
    private static final int MAX_CUSTOM_PERMISSIONS = 100;

    /**
     * Creates a custom permission (SuperAdmin only). The action name is lower case words joined by
     * dots, for example {@code reports.view}. It becomes the attribute {@code can.reports.view}, which
     * can then be granted to a template or a user, and the action {@code reports.view} in everyone's
     * {@code allowedActions}. It does nothing by itself until a feature checks it.
     */
    public PermissionResponse createPermission(String authorization, CreatePermissionRequest body, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "access.manage");
        needSuperAdmin(c);
        if (c.session().isImpersonated() || body == null || body.action() == null || body.action().length() > 60
                || !ACTION.matcher(body.action()).matches()) {
            throw ApiException.badRequest();
        }
        String description = body.description() == null ? "" : body.description().trim();
        if (description.isEmpty() || description.length() > 255 || description.codePoints().anyMatch(Character::isISOControl)) {
            throw ApiException.badRequest();
        }
        if (admin.customPermissionCount() >= MAX_CUSTOM_PERMISSIONS) {
            throw ApiException.badRequest();
        }
        admin.createCustomPermission(body.action(), description, now());
        log.info("Custom permission {} created by {}", body.action(), c.userId());
        return new PermissionResponse(true, "can." + body.action());
    }

    /**
     * Deletes a custom permission and every grant of it (SuperAdmin only). Built-in permissions
     * cannot be deleted.
     */
    public OkResponse deletePermission(String authorization, String action, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "access.manage");
        needSuperAdmin(c);
        if (c.session().isImpersonated() || action == null || !ACTION.matcher(action).matches()) {
            throw ApiException.badRequest();
        }
        if (!admin.deleteCustomPermission(action)) {
            throw ApiException.badRequest();
        }
        log.info("Custom permission {} deleted by {}", action, c.userId());
        return new OkResponse(true);
    }

    // ------------------------------------------------------------------ system policy

    public PasswordPolicyResponse getPolicy(String authorization, String remoteAddress) {
        caller(authorization, remoteAddress); // any signed-in user: the client enforces it on new passwords
        return new PasswordPolicyResponse(true, settings.passwordPolicy());
    }

    public OkResponse setPolicy(String authorization, PasswordPolicy body, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "system.configure");
        needSuperAdmin(c);
        if (c.session().isImpersonated() || body == null || SystemSettingsRepository.validate(body) != null) {
            throw ApiException.badRequest();
        }
        settings.savePasswordPolicy(body, c.userId(), now());
        log.info("Password policy changed by {}", c.userId());
        return new OkResponse(true);
    }

    /**
     * Chooses who may register themselves (SuperAdmin only): DISABLED, APPROVAL or OPEN.
     */
    public OkResponse setRegistrationMode(String authorization, RegistrationModeRequest body, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        need(c, "system.configure");
        needSuperAdmin(c);
        if (c.session().isImpersonated() || body == null || body.mode() == null
                || !SystemSettingsRepository.REGISTRATION_MODES.contains(body.mode())) {
            throw ApiException.badRequest();
        }
        settings.saveRegistrationMode(body.mode(), c.userId(), now());
        log.warn("Self-registration set to {} by {}", body.mode(), c.userId());
        return new OkResponse(true);
    }

    // ------------------------------------------------------------------ switch user

    /**
     * Starts a session as another account (SuperAdmin only). The SuperAdmin must prove they know
     * their password again by sending the auth key derived from it. A wrong key counts as a failed
     * login. The new session records who started it, and cannot change credentials or switch again.
     */
    public LoginResponse switchUser(String authorization, SwitchUserRequest body, String remoteAddress) {
        throttle(limiters.loginPerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        AuthService.AuthenticatedSession session = auth.authenticateSession(authorization);
        if (session.isImpersonated() || body == null) {
            throw ApiException.forbidden();
        }
        if (accounts.roleOf(session.userId()) != Role.SUPERADMIN) {
            throw ApiException.forbidden();
        }
        UserSummary target = admin.findUser(body.targetUserId() == null ? "" : body.targetUserId())
                .orElseThrow(ApiException::badRequest);
        if (target.id().equals(session.userId()) || "SUPERADMIN".equals(target.role())
                || !"ACTIVE".equals(target.status())) {
            throw ApiException.badRequest();
        }

        LocalDateTime now = now();
        UserRow actor = users.findById(session.userId()).orElseThrow(ApiException::invalidSession);
        String ip = ClientAddress.forStorage(remoteAddress);
        // The SuperAdmin proves the password again: an auth key on v1, a signature on v2 (a key is refused on a v2 account). A
        // key that is not even shaped like one has always counted as a wrong password here, and still does for a v1 account.
        String presentedKey = body.currentAuthKey();
        if (actor.authScheme() == net.englandtechnologies.vaultapi.auth.AuthScheme.V1 && body.reauth() == null
                && decodeFixed(presentedKey, 32) == null) {
            presentedKey = "A".repeat(43);
        }
        reauth.check(actor.id(), presentedKey, body.reauth(), remoteAddress);

        String token = newToken();
        LocalDateTime absolute = now.plus(sessionConfig.absoluteLifetime());
        if (session.absoluteExpiresAt().isBefore(absolute)) {
            absolute = session.absoluteExpiresAt(); // a switched session never outlives the SuperAdmin's own
        }
        LocalDateTime idle = now.plus(sessionConfig.idleTimeout());
        // The switched session is bound to the key of the SuperAdmin's own session (the one that just proved itself with it), or is
        // unbound exactly when that one is. It never gets a key of its own choosing.
        sessions.insert(sha256(token), target.id(), now, idle.isBefore(absolute) ? idle : absolute, absolute, ip,
                session.userId(), session.installId());
        log.warn("SuperAdmin {} switched to user {} from {}", actor.username(), target.username(), ip);

        return new LoginResponse(true, token, absolute.toInstant(ZoneOffset.UTC).toEpochMilli(),
                (int) sessionConfig.idleTimeout().toSeconds(),
                new UserInfo(target.id(), target.username(), target.displayName(), false, target.role()),
                policies.allowedActions(target.id()));
    }

    // ------------------------------------------------------------------ messages and deletion requests

    public AdminListResponse admins(String authorization, String remoteAddress) {
        caller(authorization, remoteAddress);
        return new AdminListResponse(true, admin.admins());
    }

    /**
     * A user asks for their own account to be deleted. Notifies the chosen admin, or every admin.
     */
    public OkResponse requestDeletion(String authorization, DeletionRequest body, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        if (c.session().isImpersonated()) {
            throw ApiException.forbidden();
        }
        UserRow me = users.findById(c.userId()).orElseThrow(ApiException::invalidSession);
        List<AdminContact> recipients = admin.admins().stream()
                .filter(a -> !a.id().equals(c.userId()))
                .filter(a -> body == null || body.adminId() == null || a.id().equals(body.adminId()))
                .toList();
        if (recipients.isEmpty()) {
            throw ApiException.badRequest();
        }
        LocalDateTime now = now();
        String text = me.username() + " has requested their account be deleted.";
        for (AdminContact a : recipients) {
            admin.addMessage(a.id(), c.userId(), text, now);
        }
        log.info("Deletion requested by {} ({} admin(s) notified)", me.username(), recipients.size());
        return new OkResponse(true);
    }

    /**
     * Returns the user's unread messages and marks them read. A switched session gets nothing, so
     * the SuperAdmin cannot consume the user's messages.
     */
    public MessagesResponse takeMessages(String authorization, String remoteAddress) {
        Caller c = caller(authorization, remoteAddress);
        if (c.session().isImpersonated()) {
            return new MessagesResponse(true, List.<Message>of());
        }
        return new MessagesResponse(true, admin.takeUnreadMessages(c.userId(), now()));
    }

    // ------------------------------------------------------------------ helpers

    private static void throttle(SlidingWindowLimiter.Decision decision) {
        if (!decision.allowed()) {
            throw ApiException.rateLimited(decision.retryAfterSeconds());
        }
    }

    private static byte[] decodeFixed(String text, int expected) {
        if (text == null || text.length() > 64) {
            return null;
        }
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(text);
            return decoded.length == expected ? decoded : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private String newToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static byte[] sha256(String text) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private LocalDateTime now() {
        return LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
    }
}
