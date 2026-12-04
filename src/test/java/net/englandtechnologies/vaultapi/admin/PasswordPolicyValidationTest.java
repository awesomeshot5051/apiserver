package net.englandtechnologies.vaultapi.admin;

import net.englandtechnologies.vaultapi.admin.AdminDtos.PasswordPolicy;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class PasswordPolicyValidationTest {

    private static PasswordPolicy policy(int min, int max, int entropy, int days) {
        return new PasswordPolicy(min, max, false, false, false, entropy, days);
    }

    @Test
    void acceptsSensibleValuesAndTheLimits() {
        assertNull(SystemSettingsRepository.validate(policy(12, 128, 0, 0)));
        assertNull(SystemSettingsRepository.validate(policy(16, 64, 80, 90)));
        assertNull(SystemSettingsRepository.validate(policy(14, 14, 256, 3650)));
    }

    @Test
    void lengthsCannotLeaveTheFloorAndCeiling() {
        assertEquals("minLength", SystemSettingsRepository.validate(policy(11, 128, 0, 0)));
        assertEquals("maxLength", SystemSettingsRepository.validate(policy(12, 129, 0, 0)));
        assertEquals("maxLength", SystemSettingsRepository.validate(policy(12, 11, 0, 0)));
        assertEquals("minLength", SystemSettingsRepository.validate(policy(30, 20, 0, 0)));
    }

    @Test
    void entropyAndExpiryHaveLimits() {
        assertEquals("minEntropyBits", SystemSettingsRepository.validate(policy(12, 128, -1, 0)));
        assertEquals("minEntropyBits", SystemSettingsRepository.validate(policy(12, 128, 257, 0)));
        assertEquals("expirationDays", SystemSettingsRepository.validate(policy(12, 128, 0, -1)));
        assertEquals("expirationDays", SystemSettingsRepository.validate(policy(12, 128, 0, 3651)));
    }
}
