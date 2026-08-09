package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 456 — Week-ops calendar / ICS deepen lite.
 * Calendar event cues for week-ops close — not full calendar SaaS / not Exchange.
 */
@Service
public class WeekOpsCalendarDeepenService {

    public static final String CUE =
            "Week-ops calendar deepen lite — ICS event cues; not calendar SaaS / not Exchange";

    private final AuditService auditService;

    public WeekOpsCalendarDeepenService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> deepen(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        Instant start = Instant.now().plus(1, ChronoUnit.DAYS);
        List<Map<String, Object>> events = new ArrayList<>();
        events.add(event("week-ops-close", "EU week-ops close", start.toString()));
        events.add(event("counsel-gap-digest", "Counsel gap digest", start.plus(2, ChronoUnit.DAYS).toString()));
        events.add(event("portal-sbom-refresh", "Portal SBOM freshness check", start.plus(5, ChronoUnit.DAYS).toString()));

        String ics = """
                BEGIN:VCALENDAR
                VERSION:2.0
                PRODID:-//VulnScan//WeekOps//EN
                BEGIN:VEVENT
                SUMMARY:EU week-ops close
                DTSTART:%s
                DESCRIPTION:Lab week-ops close cue
                END:VEVENT
                END:VCALENDAR
                """.formatted(start.toString().replace("-", "").replace(":", "").replace(".", ""));

        if (!dryRun) {
            auditService.record("WEEK_OPS_CALENDAR_DEEPEN", actor, "WeekOpsCalendar", "deepen",
                    "events=" + events.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("eventCount", events.size());
        out.put("events", events);
        out.put("icsCue", ics);
        out.put("wave", 456);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> event(String id, String title, String when) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("title", title);
        m.put("when", when);
        return m;
    }
}
