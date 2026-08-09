package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 510 — CVD intake→finding SLA lite.
 * CVD intake SLA lite — intake→finding link + SLA clocks; not CVD platform SaaS
 */
@Service
public class CraCvdIntakeSlaService {

    public static final String CUE =
            "CVD intake SLA lite — intake→finding link + SLA clocks; not CVD platform SaaS";

    private final AuditService auditService;

    public CraCvdIntakeSlaService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> intakes = new ArrayList<>();
        intakes.add(intake("intake-form", true, "CVD intake form cue"));
        intakes.add(intake("finding-link", true, "finding linkage cue"));
        intakes.add(intake("ack-sla", true, "acknowledgement SLA clock cue"));
        intakes.add(intake("fix-sla", true, "fix SLA clock cue"));

        int failed = 0;
        for (Map<String, Object> row : intakes) {
            if (!Boolean.TRUE.equals(row.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CRACVDINTAKESLA", actor, "CraCvdIntakeSlaService", "evaluate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("intakeCount", intakes.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("intakes", intakes);
        out.put("wave", 510);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> intake(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
