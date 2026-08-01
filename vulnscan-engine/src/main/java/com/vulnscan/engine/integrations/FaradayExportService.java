package com.vulnscan.engine.integrations;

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
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 45 — Faraday-compatible findings export (inverse of Wave 36 import).
 */
@Service
public class FaradayExportService {

    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public FaradayExportService(FindingRepository findingRepository, AuditService auditService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(Map<String, Object> body, String actor) {
        List<FindingEntity> selected = select(body);
        List<Map<String, Object>> vulns = new ArrayList<>();
        for (FindingEntity f : selected) {
            if (vulns.size() >= 500) break;
            Map<String, Object> v = new LinkedHashMap<>();
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("name", f.getTitle());
            value.put("desc", f.getDescription() == null ? f.getTitle() : f.getDescription());
            value.put("severity", mapSev(f));
            value.put("type", "Vulnerability");
            value.put("status", f.getStatus() == FindingStatus.OPEN ? "opened" : "closed");
            value.put("target", f.getLocation() == null ? "workspace" : f.getLocation());
            value.put("hostnames", List.of(f.getLocation() == null ? "workspace" : f.getLocation()));
            value.put("resolution", f.getRemediation() == null ? "" : f.getRemediation());
            value.put("_id", f.getFingerprint() == null ? f.getId().toString() : f.getFingerprint());
            value.put("cve", f.getCveId() == null ? List.of() : List.of(f.getCveId()));
            v.put("value", value);
            vulns.add(v);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("vulns", vulns);
        out.put("count", vulns.size());
        out.put("format", "faraday-json-lite");
        out.put("exportedAt", Instant.now().toString());
        out.put("cue", "Faraday-compatible vulns export — re-import via IMPORT format=faraday");
        auditService.record("FARADAY_EXPORT", actor, "Integration", "faraday",
                "count=" + vulns.size(), null);
        return out;
    }

    private List<FindingEntity> select(Map<String, Object> body) {
        if (body != null && body.get("findingIds") instanceof List<?> ids) {
            List<FindingEntity> out = new ArrayList<>();
            for (Object o : ids) {
                try {
                    findingRepository.findById(UUID.fromString(String.valueOf(o))).ifPresent(out::add);
                } catch (Exception ignored) {
                }
            }
            return out;
        }
        if (body != null && body.get("scanId") != null) {
            UUID scanId = UUID.fromString(String.valueOf(body.get("scanId")));
            return findingRepository.findByScanJobId(scanId);
        }
        return findingRepository.findTop200ByOrderByRiskScoreDesc().stream()
                .filter(f -> f.getStatus() == null || f.getStatus() == FindingStatus.OPEN)
                .limit(200)
                .toList();
    }

    private static String mapSev(FindingEntity f) {
        if (f.getSeverity() == null) return "med";
        return switch (f.getSeverity().name().toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> "critical";
            case "HIGH" -> "high";
            case "MEDIUM" -> "med";
            case "LOW" -> "low";
            default -> "info";
        };
    }
}
