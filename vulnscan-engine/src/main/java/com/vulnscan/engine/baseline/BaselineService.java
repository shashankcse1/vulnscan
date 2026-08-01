package com.vulnscan.engine.baseline;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanBaselineEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanBaselineRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 34 — SonarQube-style application baselines (lock fingerprints, compare new scans).
 */
@Service
public class BaselineService {

    private final ScanBaselineRepository baselineRepository;
    private final ApplicationRepository applicationRepository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public BaselineService(ScanBaselineRepository baselineRepository,
                           ApplicationRepository applicationRepository,
                           FindingRepository findingRepository,
                           AuditService auditService) {
        this.baselineRepository = baselineRepository;
        this.applicationRepository = applicationRepository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    public List<Map<String, Object>> list(UUID applicationId) {
        return baselineRepository.findByApplicationIdOrderByCreatedAtDesc(applicationId).stream()
                .map(this::toView).toList();
    }

    @Transactional
    public Map<String, Object> lock(UUID applicationId, UUID scanJobId, String name, String actor, UUID tenantId) {
        ApplicationEntity app = applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        List<FindingEntity> findings = findingRepository.findByScanJobId(scanJobId);
        List<Map<String, Object>> fps = new ArrayList<>();
        for (FindingEntity f : findings) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("fingerprint", f.getFingerprint());
            row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
            row.put("title", f.getTitle());
            fps.add(row);
        }
        ScanBaselineEntity e = new ScanBaselineEntity();
        e.setId(UUID.randomUUID());
        e.setApplicationId(app.getId());
        e.setName(name == null || name.isBlank() ? "baseline-" + Instant.now() : name.trim());
        e.setScanJobId(scanJobId);
        e.setFindingCount(fps.size());
        e.setLockedBy(actor);
        e.setTenantId(tenantId != null ? tenantId : app.getTenantId());
        e.setCreatedAt(Instant.now());
        try {
            e.setFingerprintsJson(objectMapper.writeValueAsString(fps));
        } catch (Exception ex) {
            e.setFingerprintsJson("[]");
        }
        baselineRepository.save(e);
        auditService.record("BASELINE_LOCKED", actor, "Baseline", e.getId().toString(),
                app.getName() + " count=" + fps.size(), e.getTenantId());
        Map<String, Object> out = toView(e);
        out.put("cue", "SonarQube-style baseline locked — compare via /baselines/{id}/compare?scanId=");
        return out;
    }

    public Map<String, Object> compare(UUID baselineId, UUID scanJobId) {
        ScanBaselineEntity baseline = baselineRepository.findById(baselineId)
                .orElseThrow(() -> new IllegalArgumentException("Baseline not found"));
        Map<String, Severity> baseSev = parseBaseline(baseline.getFingerprintsJson());
        List<FindingEntity> current = findingRepository.findByScanJobId(scanJobId);
        Map<String, FindingEntity> curr = new HashMap<>();
        current.forEach(f -> curr.put(f.getFingerprint(), f));

        List<Map<String, Object>> neu = new ArrayList<>();
        List<Map<String, Object>> fixed = new ArrayList<>();
        List<Map<String, Object>> existing = new ArrayList<>();
        List<Map<String, Object>> regressed = new ArrayList<>();

        for (Map.Entry<String, FindingEntity> e : curr.entrySet()) {
            FindingEntity f = e.getValue();
            if (!baseSev.containsKey(e.getKey())) {
                neu.add(brief(f));
            } else {
                Severity prev = baseSev.get(e.getKey());
                if (severityOrdinal(f.getSeverity()) > severityOrdinal(prev)) {
                    Map<String, Object> r = brief(f);
                    r.put("previousSeverity", prev == null ? null : prev.name());
                    regressed.add(r);
                } else {
                    existing.add(brief(f));
                }
            }
        }
        Set<String> currKeys = curr.keySet();
        for (String fp : baseSev.keySet()) {
            if (!currKeys.contains(fp)) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("fingerprint", fp);
                m.put("severity", baseSev.get(fp) == null ? null : baseSev.get(fp).name());
                fixed.add(m);
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("baselineId", baselineId.toString());
        out.put("scanId", scanJobId.toString());
        out.put("new", neu.size());
        out.put("fixed", fixed.size());
        out.put("existing", existing.size());
        out.put("regressed", regressed.size());
        out.put("newFindings", neu);
        out.put("fixedFindings", fixed);
        out.put("regressedFindings", regressed);
        out.put("passed", neu.isEmpty() && regressed.isEmpty());
        out.put("cue", "Baseline compare — fail CI if new or regressed > 0");
        return out;
    }

    private Map<String, Object> toView(ScanBaselineEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("applicationId", e.getApplicationId().toString());
        m.put("name", e.getName());
        m.put("scanJobId", e.getScanJobId() == null ? null : e.getScanJobId().toString());
        m.put("findingCount", e.getFindingCount());
        m.put("lockedBy", e.getLockedBy());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Severity> parseBaseline(String json) {
        Map<String, Severity> out = new HashMap<>();
        if (json == null || json.isBlank()) return out;
        try {
            List<Map<String, Object>> rows = objectMapper.readValue(json, List.class);
            for (Map<String, Object> row : rows) {
                Object fp = row.get("fingerprint");
                if (fp == null) continue;
                Severity sev = null;
                if (row.get("severity") != null) {
                    try {
                        sev = Severity.valueOf(String.valueOf(row.get("severity")));
                    } catch (Exception ignored) {
                    }
                }
                out.put(String.valueOf(fp), sev);
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private static Map<String, Object> brief(FindingEntity f) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", f.getId().toString());
        m.put("fingerprint", f.getFingerprint());
        m.put("title", f.getTitle());
        m.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
        return m;
    }

    private static int severityOrdinal(Severity s) {
        if (s == null) return 0;
        return switch (s) {
            case CRITICAL -> 4;
            case HIGH -> 3;
            case MEDIUM -> 2;
            case LOW -> 1;
            case INFO -> 0;
        };
    }
}
