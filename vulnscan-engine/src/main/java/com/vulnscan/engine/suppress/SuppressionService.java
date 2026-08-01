package com.vulnscan.engine.suppress;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.WaiverReasonCode;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.core.repository.SuppressionRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.program.FindingProgramService;
import com.vulnscan.engine.webhook.WebhookService;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Service
public class SuppressionService {
    private static final Set<WaiverReasonCode> TICKET_REQUIRED = EnumSet.of(
            WaiverReasonCode.ACCEPTED_RISK,
            WaiverReasonCode.COMPENSATING_CONTROL,
            WaiverReasonCode.WONT_FIX
    );

    private final SuppressionRepository repository;
    private final FindingProgramService findingProgramService;
    private final WebhookService webhookService;
    private final VulnScanProperties properties;

    public SuppressionService(SuppressionRepository repository,
                              @Lazy FindingProgramService findingProgramService,
                              WebhookService webhookService,
                              VulnScanProperties properties) {
        this.repository = repository;
        this.findingProgramService = findingProgramService;
        this.webhookService = webhookService;
        this.properties = properties;
    }

    @Transactional
    public SuppressionEntity create(String fingerprint, String reason, String ticket, Instant expiresOn, String createdBy) {
        return create(fingerprint, reason, null, ticket, expiresOn, createdBy, null);
    }

    @Transactional
    public SuppressionEntity create(String fingerprint, String reason, String reasonCodeRaw,
                                    String ticket, Instant expiresOn, String createdBy) {
        return create(fingerprint, reason, reasonCodeRaw, ticket, expiresOn, createdBy, null);
    }

    @Transactional
    public SuppressionEntity create(String fingerprint, String reason, String reasonCodeRaw,
                                    String ticket, Instant expiresOn, String createdBy, UUID tenantId) {
        if (fingerprint == null || fingerprint.isBlank()) {
            throw new IllegalArgumentException("fingerprint is required");
        }
        WaiverReasonCode code = reasonCodeRaw != null && !reasonCodeRaw.isBlank()
                ? WaiverReasonCode.from(reasonCodeRaw)
                : WaiverReasonCode.from(reason);
        if (TICKET_REQUIRED.contains(code) && (ticket == null || ticket.isBlank())) {
            throw new IllegalArgumentException("ticket is required for waiver reason code " + code);
        }
        String detail = reason == null || reason.isBlank() ? code.name() : reason;
        SuppressionEntity e = repository.findByFingerprint(fingerprint).orElseGet(SuppressionEntity::new);
        if (e.getId() == null) e.setId(UUID.randomUUID());
        e.setFingerprint(fingerprint);
        e.setReason(detail);
        e.setReasonCode(code);
        e.setTicket(ticket);
        e.setExpiresOn(expiresOn);
        e.setCreatedBy(createdBy);
        e.setCreatedAt(Instant.now());
        if (tenantId != null) e.setTenantId(tenantId);
        boolean dual = requireApproval();
        if (dual) {
            e.setStatus("PENDING");
            e.setApprovedBy(null);
            e.setApprovedAt(null);
        } else {
            e.setStatus("APPROVED");
            e.setApprovedBy(createdBy);
            e.setApprovedAt(Instant.now());
        }
        SuppressionEntity saved = repository.save(e);
        if (!dual) {
            applyToFindings(saved, createdBy == null ? "system" : createdBy);
        }
        return saved;
    }

    /** Wave 33 — approve pending waiver (maker ≠ checker). */
    @Transactional
    public SuppressionEntity approve(UUID id, String approver) {
        SuppressionEntity e = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Suppression not found"));
        if (!"PENDING".equalsIgnoreCase(e.getStatus())) {
            throw new IllegalArgumentException("Only PENDING suppressions can be approved");
        }
        if (approver != null && e.getCreatedBy() != null && approver.equals(e.getCreatedBy())) {
            throw new IllegalArgumentException("Approver must differ from creator (dual-control)");
        }
        e.setStatus("APPROVED");
        e.setApprovedBy(approver);
        e.setApprovedAt(Instant.now());
        SuppressionEntity saved = repository.save(e);
        applyToFindings(saved, approver == null ? "system" : approver);
        return saved;
    }

    @Transactional
    public SuppressionEntity reject(UUID id, String actor) {
        SuppressionEntity e = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Suppression not found"));
        if (!"PENDING".equalsIgnoreCase(e.getStatus())) {
            throw new IllegalArgumentException("Only PENDING suppressions can be rejected");
        }
        e.setStatus("REJECTED");
        e.setApprovedBy(actor);
        e.setApprovedAt(Instant.now());
        return repository.save(e);
    }

    private void applyToFindings(SuppressionEntity e, String actor) {
        FindingStatus linked = switch (e.getReasonCode()) {
            case FALSE_POSITIVE -> FindingStatus.FALSE_POSITIVE;
            case ACCEPTED_RISK, COMPENSATING_CONTROL, WONT_FIX -> FindingStatus.ACCEPTED;
            default -> null;
        };
        if (linked != null) {
            findingProgramService.markStatusByFingerprint(e.getFingerprint(), linked, actor);
        }
        if (e.getReasonCode() == WaiverReasonCode.ACCEPTED_RISK
                || e.getReasonCode() == WaiverReasonCode.COMPENSATING_CONTROL
                || e.getReasonCode() == WaiverReasonCode.WONT_FIX) {
            try {
                webhookService.notifyFindingAccepted(
                        e.getFingerprint(), e.getReasonCode().name(), e.getTicket(), actor);
            } catch (Exception ignored) {
            }
        }
    }

    public List<SuppressionEntity> list() {
        return repository.findAll();
    }

    public List<SuppressionEntity> listPending() {
        return repository.findAll().stream()
                .filter(s -> "PENDING".equalsIgnoreCase(s.getStatus()))
                .toList();
    }

    @Transactional
    public boolean delete(UUID id) {
        if (id == null || repository.findById(id).isEmpty()) return false;
        repository.deleteById(id);
        return true;
    }

    @Transactional
    public boolean deleteByFingerprint(String fingerprint) {
        if (fingerprint == null || fingerprint.isBlank()) return false;
        return repository.findByFingerprint(fingerprint).map(s -> {
            repository.delete(s);
            return true;
        }).orElse(false);
    }

    /** Wave 40 — renew exception expiry (DefectDojo-style time-boxed waiver). */
    @Transactional
    public SuppressionEntity renew(UUID id, Instant expiresOn, String reason, String actor) {
        SuppressionEntity e = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Suppression not found"));
        if (expiresOn == null) {
            throw new IllegalArgumentException("expiresOn is required");
        }
        e.setExpiresOn(expiresOn);
        e.setExpiredNotifiedAt(null);
        if (reason != null && !reason.isBlank()) {
            e.setReason(reason.trim());
        }
        if (!"PENDING".equalsIgnoreCase(e.getStatus())) {
            e.setStatus("APPROVED");
        }
        return repository.save(e);
    }

    /**
     * Wave 40 — mark expired suppressions and emit exception.expired once.
     * Does not delete; sets status=EXPIRED so apply() stops matching.
     */
    @Transactional
    public Map<String, Object> expireSweep(String actor) {
        Instant now = Instant.now();
        int expired = 0;
        int notified = 0;
        List<Map<String, Object>> items = new ArrayList<>();
        for (SuppressionEntity s : repository.findAll()) {
            if (s.getExpiresOn() == null || s.getExpiresOn().isAfter(now)) continue;
            if ("EXPIRED".equalsIgnoreCase(s.getStatus()) && s.getExpiredNotifiedAt() != null) continue;
            s.setStatus("EXPIRED");
            expired++;
            if (s.getExpiredNotifiedAt() == null) {
                try {
                    webhookService.notifyExceptionExpired(
                            s.getId() == null ? null : s.getId().toString(),
                            s.getFingerprint(),
                            s.getReasonCode() == null ? null : s.getReasonCode().name(),
                            s.getExpiresOn().toString());
                    notified++;
                } catch (Exception ignored) {
                }
                s.setExpiredNotifiedAt(now);
            }
            repository.save(s);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", s.getId().toString());
            row.put("fingerprint", s.getFingerprint());
            row.put("expiresOn", s.getExpiresOn().toString());
            items.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("expired", expired);
        out.put("notified", notified);
        out.put("items", items.stream().limit(40).toList());
        out.put("actor", actor);
        out.put("cue", "Exception expire-sweep — status=EXPIRED; waivers no longer suppress scans");
        return out;
    }

    public void apply(List<FindingDraft> findings) {
        Instant now = Instant.now();
        findings.removeIf(f -> {
            if (f.getFingerprint() == null || f.getFingerprint().isBlank()) {
                return false;
            }
            return repository.findByFingerprint(f.getFingerprint())
                    .filter(s -> "APPROVED".equalsIgnoreCase(s.getStatus() == null ? "APPROVED" : s.getStatus()))
                    .filter(s -> s.getExpiresOn() == null || s.getExpiresOn().isAfter(now))
                    .isPresent();
        });
    }

    public boolean requireApproval() {
        return properties.getSuppressions() != null && properties.getSuppressions().isRequireApproval();
    }
}
