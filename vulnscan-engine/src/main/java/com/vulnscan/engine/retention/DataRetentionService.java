package com.vulnscan.engine.retention;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.entity.AuditEventEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.AuditEventRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 33 — enterprise data retention purge (findings / audit / completed scans).
 */
@Service
public class DataRetentionService {

    private final VulnScanProperties properties;
    private final FindingRepository findingRepository;
    private final AuditEventRepository auditEventRepository;
    private final ScanJobRepository scanJobRepository;
    private final AuditService auditService;

    public DataRetentionService(VulnScanProperties properties,
                                FindingRepository findingRepository,
                                AuditEventRepository auditEventRepository,
                                ScanJobRepository scanJobRepository,
                                AuditService auditService) {
        this.properties = properties;
        this.findingRepository = findingRepository;
        this.auditEventRepository = auditEventRepository;
        this.scanJobRepository = scanJobRepository;
        this.auditService = auditService;
    }

    public Map<String, Object> policy() {
        VulnScanProperties.Retention r = properties.getRetention() == null
                ? new VulnScanProperties.Retention() : properties.getRetention();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("findingsDays", r.getFindingsDays());
        m.put("auditDays", r.getAuditDays());
        m.put("completedScansDays", r.getCompletedScansDays());
        m.put("armed", r.getFindingsDays() > 0 || r.getAuditDays() > 0 || r.getCompletedScansDays() > 0);
        m.put("cue", "Wave 33 retention — 0 days = disabled for that store");
        return m;
    }

    @Transactional
    public Map<String, Object> purge(boolean dryRun, String actor) {
        VulnScanProperties.Retention r = properties.getRetention() == null
                ? new VulnScanProperties.Retention() : properties.getRetention();
        Instant now = Instant.now();
        int findingsDeleted = 0;
        int auditDeleted = 0;
        int scansDeleted = 0;
        List<String> samples = new ArrayList<>();

        if (r.getFindingsDays() > 0) {
            Instant cutoff = now.minus(r.getFindingsDays(), ChronoUnit.DAYS);
            for (FindingEntity f : findingRepository.findAll()) {
                Instant seen = f.getFirstSeen() != null ? f.getFirstSeen() : f.getLastSeen();
                if (seen == null || seen.isAfter(cutoff)) continue;
                if (f.getStatus() == FindingStatus.OPEN) continue; // keep open risk
                if (samples.size() < 5) samples.add("finding:" + f.getId());
                if (!dryRun) {
                    findingRepository.delete(f);
                }
                findingsDeleted++;
            }
        }
        if (r.getAuditDays() > 0) {
            Instant cutoff = now.minus(r.getAuditDays(), ChronoUnit.DAYS);
            for (AuditEventEntity e : auditEventRepository.findAll()) {
                if (e.getCreatedAt() == null || e.getCreatedAt().isAfter(cutoff)) continue;
                if (samples.size() < 8) samples.add("audit:" + e.getId());
                if (!dryRun) {
                    auditEventRepository.delete(e);
                }
                auditDeleted++;
            }
        }
        if (r.getCompletedScansDays() > 0) {
            Instant cutoff = now.minus(r.getCompletedScansDays(), ChronoUnit.DAYS);
            for (ScanJobEntity j : scanJobRepository.findAll()) {
                Instant t = j.getFinishedAt() != null ? j.getFinishedAt() : j.getCreatedAt();
                if (t == null || t.isAfter(cutoff)) continue;
                if (j.getStatus() != ScanStatus.COMPLETED && j.getStatus() != ScanStatus.FAILED
                        && j.getStatus() != ScanStatus.CANCELLED) {
                    continue;
                }
                if (samples.size() < 12) samples.add("scan:" + j.getId());
                if (!dryRun) {
                    // delete findings for job first
                    for (FindingEntity f : findingRepository.findByScanJobId(j.getId())) {
                        findingRepository.delete(f);
                    }
                    scanJobRepository.delete(j);
                }
                scansDeleted++;
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("findingsDeleted", findingsDeleted);
        out.put("auditDeleted", auditDeleted);
        out.put("scansDeleted", scansDeleted);
        out.put("samples", samples);
        out.put("policy", policy());
        if (!dryRun) {
            auditService.record("RETENTION_PURGE", actor == null ? "system" : actor, "Retention",
                    UUID.randomUUID().toString(),
                    "findings=" + findingsDeleted + " audit=" + auditDeleted + " scans=" + scansDeleted);
        }
        out.put("cue", dryRun ? "Dry-run — no rows deleted" : "Retention purge applied");
        return out;
    }
}
