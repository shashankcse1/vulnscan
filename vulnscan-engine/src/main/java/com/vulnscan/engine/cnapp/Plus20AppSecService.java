package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/** Wave 26 Plus-20 — appsec cues (11–15). */
@Service
public class Plus20AppSecService {

    private final FindingRepository findingRepository;
    private final ScanJobRepository scanJobRepository;

    public Plus20AppSecService(FindingRepository findingRepository, ScanJobRepository scanJobRepository) {
        this.findingRepository = findingRepository;
        this.scanJobRepository = scanJobRepository;
    }

    /** 11) Container/root user findings. */
    public Map<String, Object> containerRootUser(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() == FindingStatus.FIXED) continue;
            String blob = FortyPackSupport.fblob(f);
            if (!(blob.contains("root user") || blob.contains("runasroot") || blob.contains("userid\":0")
                    || blob.contains("user: root") || blob.contains("runs as root")
                    || blob.contains("privileged container") || blob.contains("allowprivilegeescalation"))) {
                continue;
            }
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("reason", "container/root privilege finding open");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Open findings about root/privileged containers — image/K8s cue");
    }

    /** 12) Secret findings older than 30d still open. */
    public Map<String, Object> secretRotationOverdue(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Instant cut = Instant.now().minus(Duration.ofDays(30));
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getCategory() != FindingCategory.SECRET) continue;
            if (f.getStatus() == FindingStatus.FIXED || f.getStatus() == FindingStatus.FALSE_POSITIVE) continue;
            Instant at = f.getFirstSeen();
            if (at != null && at.isAfter(cut)) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("firstSeen", at == null ? null : at.toString());
            row.put("reason", "SECRET finding open ≥30d — rotation overdue cue");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Long-lived open SECRET findings — rotation/program cue");
    }

    /** 13) Failed scan jobs backlog. */
    public Map<String, Object> failedScansBacklog(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Instant since = Instant.now().minus(Duration.ofDays(14));
        List<Map<String, Object>> items = new ArrayList<>();
        for (ScanJobEntity j : scanJobRepository.findAll()) {
            if (tenantId != null && j.getTenantId() != null
                    && !TenantScope.normalize(tenantId).equals(j.getTenantId())) continue;
            if (j.getStatus() != ScanStatus.FAILED) continue;
            if (j.getCreatedAt() != null && j.getCreatedAt().isBefore(since)) {
                // still include recent window only
            }
            if (j.getCreatedAt() != null && j.getCreatedAt().isBefore(since)) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("scanJobId", j.getId().toString());
            row.put("targetType", j.getTargetType() == null ? null : j.getTargetType().name());
            row.put("target", j.getTarget());
            row.put("errorMessage", j.getErrorMessage());
            row.put("createdAt", j.getCreatedAt() == null ? null : j.getCreatedAt().toString());
            row.put("severity", "MEDIUM");
            row.put("reason", "FAILED scan in last 14d");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Recent FAILED scan jobs — pipeline reliability cue");
    }

    /** 14) Duplicate open fingerprints (cluster noise). */
    public Map<String, Object> duplicateOpenFingerprints(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Map<String, List<FindingEntity>> byFp = new HashMap<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() == FindingStatus.FIXED || f.getStatus() == FindingStatus.FALSE_POSITIVE) continue;
            String fp = f.getFingerprint();
            if (fp == null || fp.isBlank()) continue;
            byFp.computeIfAbsent(fp, k -> new ArrayList<>()).add(f);
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map.Entry<String, List<FindingEntity>> e : byFp.entrySet()) {
            if (e.getValue().size() < 2) continue;
            if (items.size() >= cap) break;
            FindingEntity sample = e.getValue().get(0);
            Map<String, Object> row = FortyPackSupport.baseFinding(sample);
            row.put("fingerprint", e.getKey());
            row.put("duplicateCount", e.getValue().size());
            row.put("severity", sample.getSeverity() == Severity.CRITICAL ? "CRITICAL" : "MEDIUM");
            row.put("reason", "multiple OPEN findings share fingerprint");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Duplicate open fingerprints — dedupe / merge opportunity");
    }

    /** 15) Engine fallback INFO findings (tool missing). */
    public Map<String, Object> engineFallbackHeavy(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getCategory() != FindingCategory.INFO && f.getSeverity() != Severity.INFO) continue;
            String blob = FortyPackSupport.fblob(f);
            if (!(blob.contains("fallback") || blob.contains("not available") || blob.contains("builtin")
                    || blob.contains("tool missing") || blob.contains("enricher"))) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("reason", "scan used builtin/fallback or missing enricher");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "INFO findings about missing external tools / enrichers — tooling gap cue");
    }

    private List<FindingEntity> findings(UUID tenantId) {
        List<FindingEntity> all = findingRepository.findTop200ByOrderByRiskScoreDesc();
        if (tenantId == null) return all;
        UUID t = TenantScope.normalize(tenantId);
        List<FindingEntity> out = new ArrayList<>();
        for (FindingEntity f : all) {
            if (f.getTenantId() == null || t.equals(f.getTenantId())) out.add(f);
        }
        return out;
    }
}
