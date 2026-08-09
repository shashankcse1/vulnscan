package com.vulnscan.engine.ops;

import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 440 — CodeCharta export lite.
 * cc.json-ish from findings/apps — not CodeCharta SaaS product.
 */
@Service
public class CodeChartaExportService {

    public static final String CUE =
            "CodeCharta export lite — cc.json-ish finding cues; not CodeCharta SaaS product";

    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public CodeChartaExportService(FindingRepository findingRepository, AuditService auditService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 80;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(300, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }

        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);

        List<Map<String, Object>> nodes = new ArrayList<>();
        for (FindingEntity f : findings) {
            if (nodes.size() >= limit) break;
            String path = f.getLocation() == null || f.getLocation().isBlank()
                    ? "findings/" + (f.getTitle() == null ? "unknown" : sanitize(f.getTitle()))
                    : f.getLocation();
            Map<String, Object> node = new LinkedHashMap<>();
            node.put("name", path);
            node.put("type", "File");
            Map<String, Object> attrs = new LinkedHashMap<>();
            attrs.put("rloc", 1);
            attrs.put("riskScore", f.getRiskScore());
            attrs.put("severityWeight", weight(f.getSeverity() == null ? null : f.getSeverity().name()));
            node.put("attributes", attrs);
            nodes.add(node);
        }
        if (nodes.isEmpty()) {
            Map<String, Object> seed = new LinkedHashMap<>();
            seed.put("name", "src/main/java/App.java");
            seed.put("type", "File");
            seed.put("attributes", Map.of("rloc", 10, "riskScore", 5, "severityWeight", 2));
            nodes.add(seed);
        }

        Map<String, Object> project = new LinkedHashMap<>();
        project.put("projectName", "vulnscan-findings");
        project.put("apiVersion", "1.2");
        project.put("nodes", List.of(Map.of(
                "name", "root",
                "type", "Folder",
                "children", nodes)));

        if (!dryRun) {
            auditService.record("CODECHARTA_EXPORT", actor, "CodeChartaExport", "export",
                    "nodes=" + nodes.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("nodeCount", nodes.size());
        out.put("format", "cc.json-cue");
        out.put("project", project);
        out.put("wave", 440);
        out.put("cue", CUE);
        return out;
    }

    private static String sanitize(String s) {
        return s.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._-]+", "_");
    }

    private static int weight(String sev) {
        if (sev == null) return 1;
        return switch (sev.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> 5;
            case "HIGH" -> 4;
            case "MEDIUM" -> 3;
            case "LOW" -> 2;
            default -> 1;
        };
    }
}
