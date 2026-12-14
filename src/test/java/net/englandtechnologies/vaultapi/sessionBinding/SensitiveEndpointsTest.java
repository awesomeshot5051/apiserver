package net.englandtechnologies.vaultapi.sessionBinding;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SensitiveEndpointsTest {

    @Test
    void theActionsTheTaskNamesAreSensitive() {
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v2/auth/upgrade"));
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v2/auth/upgrade/begin"));
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v2/auth/reauth/begin"));
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v1/admin/switch-user"));
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v1/auth/change-password"));
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v1/auth/change-username"));
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v1/account/email/change"));
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v1/account/email/verify"));
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v1/account/mfa/totp/disable"));
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v1/account/mfa/passwordless"));
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v1/account/mfa/passkeys/abc/delete"));
        assertTrue(SensitiveEndpoints.isSensitive("PUT", "/v1/vault/slots"));
        assertTrue(SensitiveEndpoints.isSensitive("GET", "/v1/admin/users"));
        assertTrue(SensitiveEndpoints.isSensitive("PUT", "/v1/system/policy"));
        assertTrue(SensitiveEndpoints.isSensitive("POST", "/v1/account/deletion-request"));
    }

    @Test
    void readingYourOwnDataIsNot() {
        assertFalse(SensitiveEndpoints.isSensitive("GET", "/v1/vault/slots"));
        assertFalse(SensitiveEndpoints.isSensitive("GET", "/v1/account/security"));
        assertFalse(SensitiveEndpoints.isSensitive("POST", "/v1/auth/keepalive"));
        assertFalse(SensitiveEndpoints.isSensitive("POST", "/v1/auth/logout"));
        assertFalse(SensitiveEndpoints.isSensitive("GET", "/v1/account/admins"));
    }

    @Test
    void whenInDoubtTheAnswerIsSensitive() {
        assertTrue(SensitiveEndpoints.isSensitive(null, "/v1/anything"));
        assertTrue(SensitiveEndpoints.isSensitive("GET", null));
    }
}
