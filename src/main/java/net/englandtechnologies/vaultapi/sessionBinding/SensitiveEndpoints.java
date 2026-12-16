package net.englandtechnologies.vaultapi.sessionBinding;

/**
 * Which requests an unbound session may not make when {@code vault.security.session-binding.allow-unbound-sensitive} is false
 * (docs/LOGIN_V2_PLAN.md section 6.4): everything that changes who the person is or how they sign in, everything that can
 * replace the vault key slots, becoming someone else, upgrading to v2, and everything administrative. The list is deliberately
 * written as one place. A test walks every endpoint the application maps and fails for one that is neither listed here nor named
 * as harmless in the test, so a new endpoint has to be classified on purpose.
 *
 * <p>Besides these requests, an administrator's session is treated as sensitive whatever it asks for; that rule lives in
 * {@link BindingPolicy} because it needs the role.</p>
 */
public final class SensitiveEndpoints {

    private SensitiveEndpoints() {
    }

    /**
     * @param method the HTTP method
     * @param path   the request path (no query)
     */
    public static boolean isSensitive(String method, String path) {
        if (path == null || method == null) {
            return true; // when in doubt, protect
        }
        boolean write = !method.equals("GET") && !method.equals("HEAD");
        return path.startsWith("/v1/admin/")
                || path.startsWith("/v1/system/")
                || path.equals("/v1/auth/change-password")
                || path.equals("/v1/auth/change-username")
                || (write && path.startsWith("/v1/account/mfa/"))
                || (write && path.startsWith("/v1/account/email/"))
                || path.equals("/v1/account/deletion-request")
                || (method.equals("PUT") && path.equals("/v1/vault/slots"))
                || path.equals("/v2/auth/reauth/begin")
                || path.equals("/v2/auth/upgrade")
                || path.equals("/v2/auth/upgrade/begin");
    }
}
