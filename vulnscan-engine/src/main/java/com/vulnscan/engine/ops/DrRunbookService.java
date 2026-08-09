package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 465 — DR runbook cues lite (beyond backup automation).
 * Failover/restore checklist — not Velero / not multi-region DR SaaS.
 */
@Service
public class DrRunbookService {

    public static final String CUE =
            "DR runbook lite — failover/restore checklist cues; not Velero / not multi-region DR SaaS";

    private final AuditService auditService;

    public DrRunbookService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> plan(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> steps = new ArrayList<>();
        steps.add(step(1, "declare-incident", "Declare DR incident + dual-control"));
        steps.add(step(2, "freeze-writes", "Freeze mutating APIs (cue)"));
        steps.add(step(3, "restore-ndjson", "POST /tenants/restore/run dryRun→confirm"));
        steps.add(step(4, "verify-isolation", "POST /ops/tenant-isolation/probe"));
        steps.add(step(5, "verify-gate", "EU evidence gate smoke"));
        steps.add(step(6, "unfreeze", "Resume writes + postmortem cue"));

        if (!dryRun) {
            auditService.record("DR_RUNBOOK_PLAN", actor, "DrRunbook", "plan",
                    "steps=" + steps.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("stepCount", steps.size());
        out.put("steps", steps);
        out.put("rtoHoursCue", 4);
        out.put("rpoHoursCue", 24);
        out.put("wave", 465);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> step(int n, String id, String title) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("order", n);
        m.put("id", id);
        m.put("title", title);
        return m;
    }
}
