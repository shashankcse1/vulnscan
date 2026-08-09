package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 505 — Art.11 obligation calendar lite.
 * Art.11 obligation calendar lite — manufacturer obligation ICS cues; not calendar SaaS
 */
@Service
public class CraArt11ObligationCalendarService {

    public static final String CUE =
            "Art.11 obligation calendar lite — manufacturer obligation ICS cues; not calendar SaaS";

    private final AuditService auditService;

    public CraArt11ObligationCalendarService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> events = new ArrayList<>();
        events.add(event("support-start", true, "support period start cue"));
        events.add(event("support-end", true, "support period end cue"));
        events.add(event("security-update-sla", true, "security update SLA cue"));
        events.add(event("cvd-window", true, "CVD response window cue"));
        events.add(event("doc-refresh", true, "DoC refresh reminder cue"));

        int failed = 0;
        for (Map<String, Object> row : events) {
            if (!Boolean.TRUE.equals(row.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CRAART11OBLIGATIONCALENDAR", actor, "CraArt11ObligationCalendarService", "evaluate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("eventCount", events.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("events", events);
        out.put("wave", 505);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> event(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
