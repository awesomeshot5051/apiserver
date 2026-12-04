package net.englandtechnologies.vaultapi.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The server's limits must match the client's, otherwise the server could hand out parameters the
 * client refuses (or accept ones the client would never use).
 */
class KdfParamsTest {

    @Test
    void acceptsTheLimits() {
        assertDoesNotThrow(() -> new KdfParams(1, 1, 8192, 1).validated());
        assertDoesNotThrow(() -> new KdfParams(255, 20, 524288, 16).validated());
    }

    @Test
    void rejectsEverythingOutsideTheLimits() {
        assertThrows(IllegalArgumentException.class, () -> new KdfParams(0, 3, 65536, 4).validated());
        assertThrows(IllegalArgumentException.class, () -> new KdfParams(1, 0, 65536, 4).validated());
        assertThrows(IllegalArgumentException.class, () -> new KdfParams(1, 21, 65536, 4).validated());
        assertThrows(IllegalArgumentException.class, () -> new KdfParams(1, 3, 8191, 4).validated());
        assertThrows(IllegalArgumentException.class, () -> new KdfParams(1, 3, 524289, 4).validated());
        assertThrows(IllegalArgumentException.class, () -> new KdfParams(1, 3, 65536, 0).validated());
        assertThrows(IllegalArgumentException.class, () -> new KdfParams(1, 3, 65536, 17).validated());
    }
}
