package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 499 — Golden-path assurance lite.
 * EU golden-path step assurance cues — not SOAR / not journey SaaS.
 */
@Service
public class GoldenPathAssuranceService {

    public static final String CUE =
            "Golden-path assurance lite — golden-path step cues; not SOAR / not journey SaaS";

    private final AuditService auditService;

    public GoldenPathAssuranceService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> steps = new ArrayList<>();
        steps.add(step("ingest", true, "scan/import ingest step cue"));
        steps.add(step("correlate", true, "ASPM correlate step cue"));
        steps.add(step("evidence", true, "evidence pack step cue"));
        steps.add(step("counsel", true, "counsel handoff step cue"));
        steps.add(step("authority", true, "authority pack step cue"));

        int failed = 0;
        for (Map<String, Object> s : steps) {
            if (!Boolean.TRUE.equals(s.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("GOLDEN_PATH_ASSURANCE", actor, "GoldenPathAssurance", "evaluate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("stepCount", steps.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("steps", steps);
        out.put("wave", 499);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> step(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
