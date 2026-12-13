package net.englandtechnologies.vaultapi.vault;

import net.englandtechnologies.vaultapi.vault.VaultDtos.SlotDto;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The shape rules for key slots. The server never looks inside the wrapped bytes, so these rules are all it
 * can enforce: sizes, ids, counts and the one-password-slot rule. No database is needed.
 */
class VaultSlotRulesTest {

    private static String wrapped(int bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[bytes]);
    }

    private static SlotDto slot(String type, int keyVersion) {
        return new SlotDto(UUID.randomUUID().toString(), type, 1, 0, keyVersion, wrapped(60));
    }

    private static void rejected(SlotDto dto) {
        ApiException e = assertThrows(ApiException.class, () -> VaultService.parse(dto));
        assertEquals("bad_request", e.code());
    }

    private static void rejectedSet(List<SlotDto> dtos) {
        ApiException e = assertThrows(ApiException.class, () -> VaultService.parseSet(dtos));
        assertEquals("bad_request", e.code());
    }

    @Test
    void aWellFormedSlotIsAccepted() {
        var parsed = VaultService.parse(slot("PASSWORD", 1));
        assertEquals("PASSWORD", parsed.type());
        assertEquals(60, parsed.wrapped().length);
    }

    @Test
    void theSlotIdIsStoredInCanonicalLowerCase() {
        String upper = UUID.randomUUID().toString().toUpperCase();
        var parsed = VaultService.parse(new SlotDto(upper, "PASSWORD", 1, 0, 1, wrapped(60)));
        assertEquals(upper.toLowerCase(), parsed.slotId());
    }

    @Test
    void malformedFieldsAreRefused() {
        String id = UUID.randomUUID().toString();
        rejected(null);
        rejected(new SlotDto(null, "PASSWORD", 1, 0, 1, wrapped(60)));
        rejected(new SlotDto("not-a-uuid", "PASSWORD", 1, 0, 1, wrapped(60)));
        rejected(new SlotDto(id.replace("-", ""), "PASSWORD", 1, 0, 1, wrapped(60)));
        rejected(new SlotDto(id, null, 1, 0, 1, wrapped(60)));
        rejected(new SlotDto(id, "password", 1, 0, 1, wrapped(60)));
        rejected(new SlotDto(id, "ADMIN", 1, 0, 1, wrapped(60)));
        rejected(new SlotDto(id, "PASSWORD", 0, 0, 1, wrapped(60)));
        rejected(new SlotDto(id, "PASSWORD", 256, 0, 1, wrapped(60)));
        rejected(new SlotDto(id, "PASSWORD", 1, -1, 1, wrapped(60)));
        rejected(new SlotDto(id, "PASSWORD", 1, 256, 1, wrapped(60)));
        rejected(new SlotDto(id, "PASSWORD", 1, 0, 0, wrapped(60)));
        rejected(new SlotDto(id, "PASSWORD", 1, 0, -3, wrapped(60)));
    }

    @Test
    void theWrappedSizeLimitsAreExact() {
        String id = UUID.randomUUID().toString();
        VaultService.parse(new SlotDto(id, "PASSWORD", 1, 0, 1, wrapped(16)));
        VaultService.parse(new SlotDto(id, "PASSWORD", 1, 0, 1, wrapped(512)));
        rejected(new SlotDto(id, "PASSWORD", 1, 0, 1, wrapped(15)));
        rejected(new SlotDto(id, "PASSWORD", 1, 0, 1, wrapped(513)));
        rejected(new SlotDto(id, "PASSWORD", 1, 0, 1, ""));
        rejected(new SlotDto(id, "PASSWORD", 1, 0, 1, null));
        rejected(new SlotDto(id, "PASSWORD", 1, 0, 1, "!!!not base64!!!"));
        rejected(new SlotDto(id, "PASSWORD", 1, 0, 1, "A".repeat(701)));
        // Padded base64 is not what the protocol says, and standard-alphabet characters are not url-safe.
        rejected(new SlotDto(id, "PASSWORD", 1, 0, 1, Base64.getEncoder().encodeToString(new byte[60]) + "+/"));
    }

    @Test
    void aSetNeedsOneToEightSlots() {
        rejectedSet(List.of());
        VaultService.parseSet(List.of(slot("PASSWORD", 1)));
        List<SlotDto> many = new ArrayList<>(List.of(slot("PASSWORD", 1)));
        for (int i = 0; i < 7; i++) {
            many.add(slot("RECOVERY", 1));
        }
        VaultService.parseSet(many);
        many.add(slot("RECOVERY", 1));
        rejectedSet(many);
    }

    @Test
    void aSetHasExactlyOnePasswordSlot() {
        rejectedSet(List.of(slot("RECOVERY", 1)));
        rejectedSet(List.of(slot("PASSWORD", 1), slot("PASSWORD", 1)));
        VaultService.parseSet(List.of(slot("PASSWORD", 1), slot("RECOVERY", 1), slot("DEVICE", 1)));
    }

    @Test
    void slotIdsAreUniqueAndKeyVersionsAgree() {
        SlotDto first = slot("PASSWORD", 1);
        rejectedSet(List.of(first, new SlotDto(first.slotId().toUpperCase(), "RECOVERY", 1, 0, 1, wrapped(60))));
        rejectedSet(List.of(slot("PASSWORD", 1), slot("RECOVERY", 2)));
    }
}
