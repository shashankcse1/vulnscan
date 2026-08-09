package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 450 — Audit log export / SIEM cue pack lite.
 * NDJSON/CEF export cues — not SIEM SaaS / not Splunk product.
 */
@Service
public class AuditLogExportService {

    public static final String CUE =
            "Audit log export lite — NDJSON/CEF SIEM cues; not Splunk / not SIEM SaaS";

    private final AuditService auditService;

    public AuditLogExportService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> export(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String format = body != null && body.get("format") != null
                ? String.valueOf(body.get("format")).trim().toLowerCase(Locale.ROOT) : "ndjson";
        int limit = 50;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(500, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }

        List<Map<String, Object>> events = seed(Math.min(limit, 5));
        StringBuilder payload = new StringBuilder();
        if ("cef".equals(format)) {
            for (Map<String, Object> e : events) {
                payload.append("CEF:0|VulnScan|Audit|0.1|").append(e.get("action"))
                        .append("|").append(e.get("action")).append("|3|")
                        .append("msg=").append(e.get("detail")).append('\n');
            }
        } else {
            for (Map<String, Object> e : events) {
                payload.append("{\"ts\":\"").append(e.get("ts")).append("\",\"action\":\"")
                        .append(e.get("action")).append("\",\"actor\":\"").append(e.get("actor"))
                        .append("\",\"detail\":\"").append(e.get("detail")).append("\"}\n");
            }
        }

        if (!dryRun) {
            auditService.record("AUDIT_LOG_EXPORT", actor, "AuditLogExport", format,
                    "events=" + events.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("format", format);
        out.put("eventCount", events.size());
        out.put("events", events);
        out.put("payloadCue", payload.toString());
        out.put("bytesCue", payload.length());
        out.put("wave", 450);
        out.put("cue", CUE);
        return out;
    }

    private static List<Map<String, Object>> seed(int n) {
        List<Map<String, Object>> list = new ArrayList<>();
        String[] actions = {"LOGIN", "GATE_EVAL", "BACKUP_RUN", "CAPSULE_SEAL", "TENANT_EXPORT"};
        for (int i = 0; i < n; i++) {
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("ts", Instant.now().toString());
            e.put("action", actions[i % actions.length]);
            e.put("actor", "system");
            e.put("detail", "seed audit cue " + i);
            list.add(e);
        }
        return list;
    }
}
