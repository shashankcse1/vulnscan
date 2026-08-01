package com.vulnscan.engine.finding;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.program.FindingProgramService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 40 — per-finding retest lite (DefectDojo-style).
 * Re-checks whether the fingerprint still appears among open findings for the same scan target;
 * marks FIXED when absent, else keeps OPEN and records audit.
 */
@Service
public class FindingRetestService {

    private final FindingRepository findingRepository;
    private final ScanJobRepository scanJobRepository;
    private final FindingProgramService findingProgramService;
    private final AuditService auditService;

    public FindingRetestService(FindingRepository findingRepository,
                                ScanJobRepository scanJobRepository,
                                FindingProgramService findingProgramService,
                                AuditService auditService) {
        this.findingRepository = findingRepository;
        this.scanJobRepository = scanJobRepository;
        this.findingProgramService = findingProgramService;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> retest(UUID findingId, String actor) {
        FindingEntity f = findingRepository.findById(findingId)
                .orElseThrow(() -> new IllegalArgumentException("Finding not found"));
        String fp = f.getFingerprint();
        ScanJobEntity origin = null;
        try { origin = f.getScanJob(); } catch (Exception ignored) { }

        String target = origin == null ? null : origin.getTarget();
        ScanTargetType type = origin == null ? ScanTargetType.CODE : origin.getTargetType();

        // Prefer evidence from a newer completed scan on same target (if any)
        Boolean clearedByNewer = null;
        if (target != null) {
            Instant originFinished = origin == null || origin.getFinishedAt() == null
                    ? Instant.EPOCH : origin.getFinishedAt();
            var newer = scanJobRepository.findByStatus(ScanStatus.COMPLETED).stream()
                    .filter(j -> type == j.getTargetType() && target.equals(j.getTarget()))
                    .filter(j -> j.getFinishedAt() != null && j.getFinishedAt().isAfter(originFinished))
                    .findFirst();
            if (newer.isPresent()) {
                UUID newerId = newer.get().getId();
                boolean inNewer = findingRepository.findAll().stream()
                        .anyMatch(x -> {
                            try {
                                return x.getScanJob() != null
                                        && newerId.equals(x.getScanJob().getId())
                                        && fp != null && fp.equals(x.getFingerprint())
                                        && (x.getStatus() == null || x.getStatus() == FindingStatus.OPEN);
                            } catch (Exception e) {
                                return false;
                            }
                        });
                clearedByNewer = !inNewer;
            }
        }

        String outcome;
        if (Boolean.TRUE.equals(clearedByNewer)) {
            findingProgramService.setStatus(findingId, FindingStatus.FIXED, actor);
            outcome = "FIXED";
        } else if (Boolean.FALSE.equals(clearedByNewer)) {
            outcome = "STILL_OPEN";
        } else if (f.getStatus() == FindingStatus.FIXED || f.getStatus() == FindingStatus.FALSE_POSITIVE) {
            outcome = f.getStatus().name();
        } else {
            // No newer scan — mark as retest requested (still open); operator should re-scan target
            outcome = "RETEST_NEEDED";
        }

        auditService.record("FINDING_RETEST", actor, "Finding", findingId.toString(),
                "outcome=" + outcome + " fp=" + fp, null);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingId", findingId.toString());
        out.put("fingerprint", fp);
        out.put("outcome", outcome);
        out.put("stillPresent", "STILL_OPEN".equals(outcome));
        out.put("target", target);
        out.put("cue", "DefectDojo-style retest lite — FIXED when fingerprint absent on newer scan");
        return out;
    }
}
