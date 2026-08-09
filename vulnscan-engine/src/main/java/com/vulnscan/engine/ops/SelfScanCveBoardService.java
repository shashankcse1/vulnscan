package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 469 — Self-scan CVE board lite (control-plane dependencies).
 * Seed dependency CVE cues — not full SCA SaaS of VulnScan itself.
 */
@Service
public class SelfScanCveBoardService {

    public static final String CUE =
            "Self-scan CVE board lite — control-plane dependency CVE cues; not full self-SCA SaaS";

    private final AuditService auditService;

    public SelfScanCveBoardService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> items = new ArrayList<>();
        items.add(cve("CVE-LAB-SPRING", "MEDIUM", "spring-web", "monitor"));
        items.add(cve("CVE-LAB-H2", "LOW", "h2", "lab-only"));
        items.add(cve("CVE-LAB-JACKSON", "LOW", "jackson-databind", "monitor"));

        int critical = 0;
        for (Map<String, Object> i : items) {
            if ("CRITICAL".equalsIgnoreCase(String.valueOf(i.get("severity")))) critical++;
        }

        if (!dryRun) {
            auditService.record("SELF_SCAN_CVE_BOARD", actor, "SelfScanCveBoard", "board",
                    "items=" + items.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("count", items.size());
        out.put("criticalCount", critical);
        out.put("passed", critical == 0);
        out.put("items", items);
        out.put("wave", 469);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> cve(String id, String sev, String component, String action) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("severity", sev);
        m.put("component", component);
        m.put("action", action);
        return m;
    }
}
