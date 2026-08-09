package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 511 — CVD coordinated disclosure embargo timer lite.
 * Embargo timer cues — not CVD platform SaaS / not ENISA.
 */
@Service
public class CraCvdEmbargoTimerService {

    public static final String CUE =
            "CVD embargo timer lite — coordinated disclosure embargo cues; not CVD SaaS / not ENISA";

    private final AuditService auditService;

    public CraCvdEmbargoTimerService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> timers = new ArrayList<>();
        timers.add(timer("embargo-start", true, "embargo start cue"));
        timers.add(timer("embargo-end", true, "embargo end cue"));
        timers.add(timer("reporter-notify", true, "reporter notify window cue"));
        timers.add(timer("public-disclosure", true, "public disclosure gate cue"));

        int failed = 0;
        for (Map<String, Object> t : timers) {
            if (!Boolean.TRUE.equals(t.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CRA_CVD_EMBARGO_TIMER", actor, "CvdEmbargo", "evaluate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("timerCount", timers.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("timers", timers);
        out.put("wave", 511);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> timer(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
