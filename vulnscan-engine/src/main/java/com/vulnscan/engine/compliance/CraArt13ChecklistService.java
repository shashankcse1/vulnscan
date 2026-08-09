package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 504 — Art.13 essential-requirements checklist lite.
 * Art.13 checklist lite — essential-requirements per SKU cues; not notified-body cert
 */
@Service
public class CraArt13ChecklistService {

    public static final String CUE =
            "Art.13 checklist lite — essential-requirements per SKU cues; not notified-body cert";

    private final AuditService auditService;

    public CraArt13ChecklistService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> checks = new ArrayList<>();
        checks.add(check("auth", true, "authentication & access control cue"));
        checks.add(check("integrity", true, "software integrity / secure update cue"));
        checks.add(check("confidentiality", true, "confidentiality of data cue"));
        checks.add(check("minimize", true, "attack surface minimization cue"));
        checks.add(check("vuln-handling", true, "vulnerability handling process cue"));
        checks.add(check("sbom", true, "SBOM availability cue"));

        int failed = 0;
        for (Map<String, Object> row : checks) {
            if (!Boolean.TRUE.equals(row.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CRAART13CHECKLIST", actor, "CraArt13ChecklistService", "evaluate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("checkCount", checks.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("checks", checks);
        out.put("wave", 504);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> check(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
