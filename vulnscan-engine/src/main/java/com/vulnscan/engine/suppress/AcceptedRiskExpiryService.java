package com.vulnscan.engine.suppress;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 344 — Accepted-risk expiry with auto-reopen (SecObserve parity deepen).
 * Extends exception expire-sweep to reopen ACCEPTED findings for expired fingerprints.
 */
@Service
public class AcceptedRiskExpiryService {

    public static final String CUE =
            "Accepted-risk expiry + reopen lite — expired waivers reopen ACCEPTED findings; not full GRC";

    private final SuppressionService suppressionService;
    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public AcceptedRiskExpiryService(SuppressionService suppressionService,
                                     FindingRepository findingRepository,
                                     AuditService auditService) {
        this.suppressionService = suppressionService;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> expireAndReopen(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean reopen = body == null || body.get("reopenFindings") == null
                || Boolean.parseBoolean(String.valueOf(body.get("reopenFindings")));

        if (dryRun) {
            Instant now = Instant.now();
            int wouldExpire = 0;
            List<String> fps = new ArrayList<>();
            for (var s : suppressionService.list()) {
                if (s.getExpiresOn() == null || s.getExpiresOn().isAfter(now)) continue;
                if ("EXPIRED".equalsIgnoreCase(s.getStatus()) && s.getExpiredNotifiedAt() != null) continue;
                wouldExpire++;
                if (s.getFingerprint() != null) fps.add(s.getFingerprint());
            }
            int wouldReopen = 0;
            if (reopen) {
                for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
                    if (f.getStatus() != FindingStatus.ACCEPTED) continue;
                    if (fps.contains(f.getFingerprint())) wouldReopen++;
                }
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("wouldExpire", wouldExpire);
            out.put("wouldReopen", wouldReopen);
            out.put("reopenFindings", reopen);
            out.put("wave", 344);
            out.put("cue", CUE);
            return out;
        }

        Map<String, Object> sweep = suppressionService.expireSweep(actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = sweep.get("items") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        List<String> fingerprints = new ArrayList<>();
        for (Map<String, Object> row : items) {
            if (row.get("fingerprint") != null) fingerprints.add(String.valueOf(row.get("fingerprint")));
        }

        int reopened = 0;
        List<Map<String, Object>> reopenedItems = new ArrayList<>();
        if (reopen && !fingerprints.isEmpty()) {
            Instant now = Instant.now();
            for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
                if (f.getStatus() != FindingStatus.ACCEPTED) continue;
                if (!fingerprints.contains(f.getFingerprint())) continue;
                if (tenantId != null && f.getTenantId() != null && !tenantId.equals(f.getTenantId())) continue;
                f.setStatus(FindingStatus.OPEN);
                f.setLastSeen(now);
                findingRepository.save(f);
                reopened++;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("findingId", f.getId().toString());
                row.put("fingerprint", f.getFingerprint());
                row.put("title", f.getTitle());
                reopenedItems.add(row);
            }
            auditService.record("ACCEPTED_RISK_REOPEN", actor, "AcceptedRiskExpiry", null,
                    "reopened=" + reopened, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", false);
        out.put("expireSweep", sweep);
        out.put("reopened", reopened);
        out.put("reopenedFindings", reopenedItems.stream().limit(40).toList());
        out.put("reopenFindings", reopen);
        out.put("wave", 344);
        out.put("cue", CUE);
        return out;
    }
}
