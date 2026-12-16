package net.englandtechnologies.vaultapi.vault;

import jakarta.annotation.PostConstruct;
import net.englandtechnologies.vaultapi.access.PolicyEngine;
import net.englandtechnologies.vaultapi.auth.AuthService;
import net.englandtechnologies.vaultapi.auth.RateLimiters;
import net.englandtechnologies.vaultapi.auth.Reauthenticator;
import net.englandtechnologies.vaultapi.auth.SlidingWindowLimiter;
import net.englandtechnologies.vaultapi.config.VaultProperties;
import net.englandtechnologies.vaultapi.vault.VaultDtos.ReplaceSlotsRequest;
import net.englandtechnologies.vaultapi.vault.VaultDtos.SlotDto;
import net.englandtechnologies.vaultapi.vault.VaultDtos.SlotsResponse;
import net.englandtechnologies.vaultapi.vault.VaultDtos.SyncInfo;
import net.englandtechnologies.vaultapi.vault.VaultSlotRepository.Slot;
import net.englandtechnologies.vaultapi.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Vault key slots. The vault is client side: files never reach this server. All it keeps per account is the
 * vault key wrapped in one or more slots, which only the client can open. The server checks shapes and rules
 * and never interprets the wrapped bytes (it could not: the wrapping key comes from a password it never sees).
 *
 * <ul>
 * <li>Reading and replacing need the {@code files.manage} action, and are refused to a switched-user session
 * (slots are material for offline password guessing, and the SuperAdmin does not need them).</li>
 * <li>Replacing needs the current password again ({@code currentAuthKey}). A stolen session token could
 * otherwise overwrite the slots with garbage, and the owner could no longer unlock on a new computer.</li>
 * <li>{@code expectedRevision} makes a second computer's change fail with {@code vault_conflict} instead of
 * silently replacing the first one's vault key.</li>
 * <li>A password change carries the new PASSWORD slot with it ({@link #applyPasswordChange}) and runs in the same
 * transaction as the new credentials.</li>
 * </ul>
 */
@Service
public class VaultService {

    private static final Logger log = LoggerFactory.getLogger(VaultService.class);

    /** Server-side sync is a later, paid feature. Nothing implements it yet, whatever the setting says. */
    private static final boolean SYNC_IMPLEMENTED = false;

    static final int MAX_SLOTS = 8;
    static final int MIN_WRAPPED = 16;
    static final int MAX_WRAPPED = 512;
    private static final Set<String> TYPES = Set.of("PASSWORD", "RECOVERY", "DEVICE");

    private final VaultSlotRepository repository;
    private final AuthService auth;
    private final PolicyEngine policies;
    private final Reauthenticator reauth;
    private final RateLimiters limiters;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final VaultProperties properties;

    public VaultService(VaultSlotRepository repository, AuthService auth, PolicyEngine policies,
                        Reauthenticator reauth, RateLimiters limiters, TransactionTemplate tx, Clock clock,
                        VaultProperties properties) {
        this.repository = repository;
        this.auth = auth;
        this.policies = policies;
        this.reauth = reauth;
        this.limiters = limiters;
        this.tx = tx;
        this.clock = clock;
        this.properties = properties;
    }

    @PostConstruct
    void warnAboutSync() {
        if (properties.sync() != null && properties.sync().enabled()) {
            log.warn("vault.sync.enabled is set, but this version has no server-side sync. The setting is ignored.");
        }
    }

    // ------------------------------------------------------------------ read

    public SlotsResponse slots(String authorizationHeader, String remoteAddress) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        String userId = authorize(authorizationHeader);
        int revision = repository.revision(userId);
        return response(revision, repository.slots(userId));
    }

    // ------------------------------------------------------------------ replace

    public SlotsResponse replace(String authorizationHeader, ReplaceSlotsRequest body, String remoteAddress) {
        throttle(limiters.keepalivePerIp.tryAcquire(RateLimiters.limiterKey(remoteAddress)));
        String userId = authorize(authorizationHeader);
        if (body == null || body.expectedRevision() == null || body.expectedRevision() < 0 || body.slots() == null) {
            throw ApiException.badRequest();
        }
        List<Slot> slots = parseSet(body.slots());
        // The cheap checks are done. Now the password: it is hashed, and a wrong one counts as a failed login.
        reauth.require(userId, body.currentAuthKey(), body.reauth(), remoteAddress);

        LocalDateTime now = now();
        int expected = body.expectedRevision();
        int revision = tx.execute(status -> {
            repository.lockAccount(userId);
            int current = repository.revision(userId);
            if (expected != current) {
                throw ApiException.vaultConflict();
            }
            int version = slots.getFirst().keyVersion();
            int existing = repository.keyVersion(userId).orElse(0);
            boolean allowed = current == 0 ? version == 1 : (version == existing || version == existing + 1);
            if (!allowed) {
                throw ApiException.badRequest();
            }
            repository.replaceAll(userId, slots, current + 1, now);
            return current + 1;
        });
        log.info("Vault key slots replaced for user {}: revision {}, {} slot(s)", userId, revision, slots.size());
        return response(revision, repository.slots(userId));
    }

    // ------------------------------------------------------------------ password change

    /**
     * Checks a slot's shape. Used by the password change before it spends time hashing.
     *
     * @return the parsed slot, or null when {@code dto} is null
     * @throws ApiException bad_request for anything malformed
     */
    public Slot parseOptional(SlotDto dto) {
        return dto == null ? null : parse(dto);
    }

    /**
     * Part of a password change. Must run inside the transaction that replaces the credentials, so the new
     * credentials and the new slot are stored together or not at all.
     *
     * <ul>
     * <li>An account without a vault: both values must be absent.</li>
     * <li>An account with a vault: both are required (the new PASSWORD slot, wrapping the same vault key version,
     * and the revision the client read), otherwise the vault could no longer be opened with the new password.</li>
     * </ul>
     *
     * @return the new revision, or null when the account has no vault
     * @throws ApiException bad_request, vault_slot_required or vault_conflict
     */
    public Integer applyPasswordChange(String userId, Integer expectedRevision, Slot slot, LocalDateTime now) {
        repository.lockAccount(userId);
        int current = repository.revision(userId);
        if (current == 0) {
            if (slot != null || expectedRevision != null) {
                throw ApiException.badRequest();
            }
            return null;
        }
        if (slot == null || expectedRevision == null) {
            throw ApiException.vaultSlotRequired();
        }
        if (expectedRevision != current) {
            throw ApiException.vaultConflict();
        }
        if (!"PASSWORD".equals(slot.type()) || slot.keyVersion() != repository.keyVersion(userId).orElse(-1)) {
            throw ApiException.badRequest();
        }
        repository.replacePassword(userId, slot, current + 1, now);
        return current + 1;
    }

    // ------------------------------------------------------------------ validation

    /**
     * Shape rules for a complete set: 1 to 8 slots, unique ids, exactly one PASSWORD slot, one key version.
     */
    static List<Slot> parseSet(List<SlotDto> dtos) {
        if (dtos.isEmpty() || dtos.size() > MAX_SLOTS) {
            throw ApiException.badRequest();
        }
        List<Slot> slots = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        int passwordSlots = 0;
        for (SlotDto dto : dtos) {
            Slot slot = parse(dto);
            if (!ids.add(slot.slotId())) {
                throw ApiException.badRequest();
            }
            if ("PASSWORD".equals(slot.type())) {
                passwordSlots++;
            }
            if (slot.keyVersion() != dtos.getFirst().vaultKeyVersion()) {
                throw ApiException.badRequest();
            }
            slots.add(slot);
        }
        if (passwordSlots != 1) {
            throw ApiException.badRequest();
        }
        return slots;
    }

    static Slot parse(SlotDto dto) {
        if (dto == null || dto.slotId() == null || dto.type() == null || dto.wrapped() == null) {
            throw ApiException.badRequest();
        }
        String id = canonicalUuid(dto.slotId());
        if (!TYPES.contains(dto.type())) {
            throw ApiException.badRequest();
        }
        if (dto.slotVersion() < 1 || dto.slotVersion() > 255 || dto.kdfFlags() < 0 || dto.kdfFlags() > 255
                || dto.vaultKeyVersion() < 1) {
            throw ApiException.badRequest();
        }
        byte[] wrapped = decodeWrapped(dto.wrapped());
        return new Slot(id, dto.type(), dto.slotVersion(), dto.kdfFlags(), dto.vaultKeyVersion(), wrapped);
    }

    private static String canonicalUuid(String text) {
        if (text.length() != 36) {
            throw ApiException.badRequest();
        }
        try {
            return UUID.fromString(text).toString();
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest();
        }
    }

    private static byte[] decodeWrapped(String text) {
        if (text.length() > 700) {
            throw ApiException.badRequest();
        }
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(text);
            if (bytes.length < MIN_WRAPPED || bytes.length > MAX_WRAPPED) {
                throw ApiException.badRequest();
            }
            return bytes;
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest();
        }
    }

    // ------------------------------------------------------------------ helpers

    private String authorize(String authorizationHeader) {
        AuthService.AuthenticatedSession session = auth.authenticateSession(authorizationHeader);
        if (session.isImpersonated() || !policies.allowedActions(session.userId()).contains("files.manage")) {
            throw ApiException.forbidden();
        }
        return session.userId();
    }

    private SlotsResponse response(int revision, List<Slot> slots) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        List<SlotDto> dtos = slots.stream()
                .map(s -> new SlotDto(s.slotId(), s.type(), s.slotVersion(), s.kdfFlags(), s.keyVersion(),
                        encoder.encodeToString(s.wrapped())))
                .toList();
        boolean sync = SYNC_IMPLEMENTED && properties.sync() != null && properties.sync().enabled();
        return new SlotsResponse(true, revision, dtos, new SyncInfo(sync));
    }

    private static void throttle(SlidingWindowLimiter.Decision decision) {
        if (!decision.allowed()) {
            throw ApiException.rateLimited(decision.retryAfterSeconds());
        }
    }

    private LocalDateTime now() {
        return LocalDateTime.now(clock).truncatedTo(ChronoUnit.MILLIS);
    }
}
