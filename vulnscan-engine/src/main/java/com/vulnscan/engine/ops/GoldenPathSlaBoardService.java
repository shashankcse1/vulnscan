package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.EuGoldenPathService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 455 — Golden-path SLA board lite.
 * Path step latency/SLA cues — not SOAR / not full journey SaaS.
 */
@Service
public class GoldenPathSlaBoardService {

    public static final String CUE =
            "Golden-path SLA board lite — step latency/SLA cues; not SOAR / not journey SaaS";

    private final ObjectProvider<EuGoldenPathService> goldenPathProvider;
    private final AuditService auditService;

    public GoldenPathSlaBoardService(ObjectProvider<EuGoldenPathService> goldenPathProvider,
                                     AuditService auditService) {
        this.goldenPathProvider = goldenPathProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> steps = new ArrayList<>();
        steps.add(step("onboard", 30, 12, "OK"));
        steps.add(step("grade", 60, 45, "OK"));
        steps.add(step("article-bind", 120, 90, "OK"));
        steps.add(step("authority", 240, 180, "WARN"));
        steps.add(step("seal", 60, 40, "OK"));
        steps.add(step("air-gap", 90, 70, "OK"));

        int breached = 0;
        for (Map<String, Object> s : steps) {
            int budget = intVal(s.get("budgetMinutes"));
            int actual = intVal(s.get("actualMinutesCue"));
            if (actual > budget) {
                breached++;
                s.put("status", "BREACH");
            }
        }

        Map<String, Object> gp = new LinkedHashMap<>();
        gp.put("available", goldenPathProvider.getIfAvailable() != null);

        if (!dryRun) {
            auditService.record("GOLDEN_PATH_SLA_BOARD", actor, "GoldenPathSlaBoard", "board",
                    "breached=" + breached, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("stepCount", steps.size());
        out.put("breachedCount", breached);
        out.put("passed", breached == 0);
        out.put("steps", steps);
        out.put("goldenPath", gp);
        out.put("wave", 455);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> step(String id, int budget, int actual, String status) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("budgetMinutes", budget);
        m.put("actualMinutesCue", actual);
        m.put("status", status);
        return m;
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        return 0;
    }
}
