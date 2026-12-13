package net.englandtechnologies.vaultapi.vault;

import java.util.List;

/**
 * Request and response bodies of the vault key slot endpoints. Field names are the wire format
 * (docs/API.md, section 11).
 */
public final class VaultDtos {

    private VaultDtos() {
    }

    /**
     * One key slot as it travels. The server treats everything but the shape as opaque.
     *
     * @param slotId          the slot's UUID
     * @param type            {@code PASSWORD}, {@code RECOVERY} or {@code DEVICE}
     * @param slotVersion     version of the client's wrapping scheme (1 to 255), stored and not interpreted
     * @param kdfFlags        client-defined flags (0 to 255), stored and not interpreted
     * @param vaultKeyVersion generation of the vault key the slot holds, at least 1
     * @param wrapped         base64url without padding, 16 to 512 bytes
     */
    public record SlotDto(String slotId, String type, int slotVersion, int kdfFlags, int vaultKeyVersion,
                          String wrapped) {
    }

    /**
     * Server-side sync is reserved for a later, paid version. It is always unavailable in this one.
     */
    public record SyncInfo(boolean available) {
    }

    public record SlotsResponse(boolean ok, int revision, List<SlotDto> slots, SyncInfo sync) {
    }

    /**
     * @param currentAuthKey   auth key of the current password: replacing the slots needs the password again, so a
     *                         stolen session cannot lock the owner out of new computers. Refused for an account on v2
     * @param reauth           the v2 proof of the password, for an account on v2
     * @param expectedRevision the revision the client read, 0 when there is no vault yet
     * @param slots            the complete new set
     */
    public record ReplaceSlotsRequest(String currentAuthKey, Integer expectedRevision, List<SlotDto> slots,
                                      net.englandtechnologies.vaultapi.auth.ReauthProof reauth) {
    }
}
