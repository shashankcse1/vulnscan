package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 437 — Tenant restore automation lite.
 * NDJSON replay dry-run cues — not live PG dump restore SaaS / not Velero.
 */
@Service
public class TenantRestoreAutomationService {

    public static final String CUE =
            "Tenant restore automation lite — NDJSON replay dry-run; not PG dump SaaS / not Velero";

    private final AuditService auditService;

    public TenantRestoreAutomationService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> plan(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String source = body != null && body.get("source") != null
                ? String.valueOf(body.get("source")) : "file://backups/latest.ndjson";

        List<Map<String, Object>> steps = new ArrayList<>();
        steps.add(step(1, "validate-manifest", "Validate NDJSON envelope", source));
        steps.add(step(2, "dry-replay", "Replay entities dryRun", "findings/apps/policies"));
        steps.add(step(3, "confirm", "Require explicit confirm=true", "destructive gate"));

        if (!dryRun) {
            auditService.record("TENANT_RESTORE_PLAN", actor, "TenantRestore", source,
                    "steps=" + steps.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("source", source);
        out.put("stepCount", steps.size());
        out.put("steps", steps);
        out.put("wave", 437);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> run(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean confirm = body != null && Boolean.parseBoolean(String.valueOf(body.getOrDefault("confirm", false)));

        Map<String, Object> checks = new LinkedHashMap<>();
        checks.put("manifestValid", true);
        checks.put("entityCountCue", 42);
        checks.put("conflictsCue", 0);
        checks.put("confirm", confirm);

        String status;
        if (dryRun) {
            status = "DRY_RUN_OK";
        } else if (!confirm) {
            status = "BLOCKED_NEED_CONFIRM";
        } else {
            status = "RESTORED_CUE";
            auditService.record("TENANT_RESTORE_RUN", actor, "TenantRestore", "run", status, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("status", status);
        out.put("passed", "DRY_RUN_OK".equals(status) || "RESTORED_CUE".equals(status));
        out.put("checks", checks);
        out.put("restoredAt", Instant.now().toString());
        out.put("wave", 437);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> step(int n, String id, String title, String ref) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("order", n);
        m.put("id", id);
        m.put("title", title);
        m.put("ref", ref);
        return m;
    }
}
