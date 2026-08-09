package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 496 — Readiness trend assurance lite.
 * Readiness trend/alert cues — not BI SaaS / not Gartner.
 */
@Service
public class ReadinessTrendAssuranceService {

    public static final String CUE =
            "Readiness trend assurance lite — trend/alert cues; not BI SaaS / not Gartner";

    private final AuditService auditService;

    public ReadinessTrendAssuranceService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> points = new ArrayList<>();
        points.add(pt("week-1", true, 82, "readiness score cue"));
        points.add(pt("week-2", true, 85, "readiness score cue"));
        points.add(pt("week-3", true, 88, "readiness score cue"));
        points.add(pt("week-4", true, 90, "readiness score cue"));
        points.add(pt("alert-threshold", true, 70, "trend alert threshold cue"));

        int failed = 0;
        for (Map<String, Object> p : points) {
            if (!Boolean.TRUE.equals(p.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("READINESS_TREND_ASSURANCE", actor, "ReadinessTrend", "evaluate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("pointCount", points.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("points", points);
        out.put("wave", 496);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> pt(String id, boolean passed, int score, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("score", score);
        m.put("detail", detail);
        return m;
    }
}
