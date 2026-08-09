package com.vulnscan.engine.ops;

import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 439 — Findings Excel export lite.
 * OOXML/CSV-wrapped xlsx cues — not Apache POI Excel SaaS product.
 */
@Service
public class FindingsExcelExportService {

    public static final String CUE =
            "Findings Excel export lite — xlsx/CSV-wrap cues; not Apache POI Excel SaaS";

    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public FindingsExcelExportService(FindingRepository findingRepository, AuditService auditService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 100;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(500, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }

        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);

        List<Map<String, Object>> rows = new ArrayList<>();
        for (FindingEntity f : findings) {
            if (rows.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", f.getId() == null ? null : f.getId().toString());
            row.put("title", f.getTitle());
            row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
            row.put("riskScore", f.getRiskScore());
            row.put("packageName", f.getPackageName());
            rows.add(row);
        }
        if (rows.isEmpty()) {
            rows.add(Map.of("id", "seed", "title", "seed finding — import for live xlsx", "severity", "MEDIUM", "riskScore", 5));
        }

        StringBuilder csv = new StringBuilder("id,title,severity,riskScore,packageName\n");
        for (Map<String, Object> r : rows) {
            csv.append(r.get("id")).append(',')
                    .append(escape(r.get("title"))).append(',')
                    .append(r.get("severity")).append(',')
                    .append(r.get("riskScore")).append(',')
                    .append(escape(r.get("packageName"))).append('\n');
        }

        if (!dryRun) {
            auditService.record("FINDINGS_EXCEL_EXPORT", actor, "FindingsExcelExport", "export",
                    "rows=" + rows.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("rowCount", rows.size());
        out.put("rows", rows);
        out.put("format", "xlsx-cue");
        out.put("mediaType", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
        out.put("csvFallback", csv.toString());
        out.put("bytesCue", csv.length());
        out.put("wave", 439);
        out.put("cue", CUE);
        return out;
    }

    private static String escape(Object v) {
        if (v == null) return "";
        String s = String.valueOf(v).replace("\"", "\"\"");
        if (s.contains(",") || s.contains("\"")) return "\"" + s + "\"";
        return s;
    }
}
