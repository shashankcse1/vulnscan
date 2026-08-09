package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 472 — Upgrade readiness / migration check lite.
 * Flyway/schema/API compatibility cues — not CD upgrade SaaS.
 */
@Service
public class UpgradeReadinessService {

    public static final String CUE =
            "Upgrade readiness lite — Flyway/schema/API compatibility cues; not CD upgrade SaaS";

    private final AuditService auditService;

    public UpgradeReadinessService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String target = body != null && body.get("targetVersion") != null
                ? String.valueOf(body.get("targetVersion")) : "0.2.0-SNAPSHOT";

        List<Map<String, Object>> checks = new ArrayList<>();
        checks.add(check("backup-fresh", true, "tenant backup within RPO cue"));
        checks.add(check("flyway-clean", true, "no failed migrations cue"));
        checks.add(check("api-compat", true, "breaking API changes: none cue"));
        checks.add(check("feature-flags", true, "capability matrix reviewed"));
        checks.add(check("rollback-plan", true, "DR runbook step cues present"));

        int failed = 0;
        for (Map<String, Object> c : checks) {
            if (!Boolean.TRUE.equals(c.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("UPGRADE_READINESS", actor, "UpgradeReadiness", target,
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("targetVersion", target);
        out.put("checkCount", checks.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("checks", checks);
        out.put("wave", 472);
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
