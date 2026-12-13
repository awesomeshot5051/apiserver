package net.englandtechnologies.vaultapi.vault;

import net.englandtechnologies.vaultapi.web.ApiException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

/**
 * Key slot rows. All SQL is parameterized. The methods that change rows must run inside a transaction
 * that has called {@link #lockAccount(String)}, so two requests for the same account cannot interleave.
 */
@Repository
public class VaultSlotRepository {

    /**
     * A slot row. {@code wrapped} is opaque to the server.
     */
    public record Slot(String slotId, String type, int slotVersion, int kdfFlags, int keyVersion, byte[] wrapped) {
    }

    private final JdbcClient jdbc;

    public VaultSlotRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * Serializes everything that changes this account's slots. Call it first, inside the transaction.
     *
     * @throws ApiException invalid_session if the account is gone
     */
    public void lockAccount(String userId) {
        jdbc.sql("SELECT id FROM users WHERE id = ? FOR UPDATE").param(userId).query(String.class).optional()
                .orElseThrow(ApiException::invalidSession);
    }

    /**
     * @return the number of changes made to the account's slots, 0 when it has no vault
     */
    public int revision(String userId) {
        return jdbc.sql("SELECT COALESCE(MAX(revision), 0) FROM vault_slots WHERE user_id = ?")
                .param(userId).query(Integer.class).single();
    }

    /**
     * @return the vault key version of the account's slots, empty when it has no vault
     */
    public Optional<Integer> keyVersion(String userId) {
        return jdbc.sql("SELECT MAX(key_version) FROM vault_slots WHERE user_id = ?")
                .param(userId).query(Integer.class).optional();
    }

    public List<Slot> slots(String userId) {
        return jdbc.sql("SELECT slot_id, slot_type, slot_version, kdf_flags, key_version, wrapped FROM vault_slots "
                        + "WHERE user_id = ? ORDER BY created_at, slot_id")
                .param(userId)
                .query((rs, row) -> new Slot(rs.getString("slot_id"), rs.getString("slot_type"), rs.getInt("slot_version"),
                        rs.getInt("kdf_flags"), rs.getInt("key_version"), rs.getBytes("wrapped")))
                .list();
    }

    /**
     * Replaces the whole set. Every row gets the new revision.
     */
    public void replaceAll(String userId, List<Slot> slots, int revision, LocalDateTime now) {
        jdbc.sql("DELETE FROM vault_slots WHERE user_id = ?").param(userId).update();
        for (Slot slot : slots) {
            insert(userId, slot, revision, now);
        }
    }

    /**
     * Replaces the account's PASSWORD slot and keeps the others, because a recovery slot does not depend on the
     * password. Every row gets the new revision.
     */
    public void replacePassword(String userId, Slot slot, int revision, LocalDateTime now) {
        jdbc.sql("DELETE FROM vault_slots WHERE user_id = ? AND slot_type = 'PASSWORD'").param(userId).update();
        insert(userId, slot, revision, now);
        jdbc.sql("UPDATE vault_slots SET revision = ? WHERE user_id = ?").param(revision).param(userId).update();
    }

    private void insert(String userId, Slot slot, int revision, LocalDateTime now) {
        jdbc.sql("INSERT INTO vault_slots (user_id, slot_id, slot_type, slot_version, kdf_flags, key_version, wrapped, "
                        + "revision, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .param(userId).param(slot.slotId()).param(slot.type()).param(slot.slotVersion()).param(slot.kdfFlags())
                .param(slot.keyVersion()).param(slot.wrapped()).param(revision).param(now).update();
    }
}
