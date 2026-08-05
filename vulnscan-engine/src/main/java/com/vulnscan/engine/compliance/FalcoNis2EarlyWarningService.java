package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.runtime.RuntimeIngestService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 297 — Falco → NIS2 Art.23 early-warning cue.
 * Maps runtime Falco events to draft early-warning pack — not Falco daemon / not national CSIRT portal.
 */
@Service
public class FalcoNis2EarlyWarningService {

    public static final String CUE =
            "Falco → NIS2 Art.23 early-warning cue lite — not Falco daemon / not national CSIRT portal";

    private final ObjectProvider<RuntimeIngestService> runtimeIngestProvider;
    private final ObjectProvider<Nis2IncidentNotificationService> incidentServiceProvider;
    private final AuditService auditService;

    public FalcoNis2EarlyWarningService(ObjectProvider<RuntimeIngestService> runtimeIngestProvider,
                                          ObjectProvider<Nis2IncidentNotificationService> incidentServiceProvider,
                                          AuditService auditService) {
        this.runtimeIngestProvider = runtimeIngestProvider;
        this.incidentServiceProvider = incidentServiceProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> fromFalco(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> events = resolveEvents(body);
        List<Map<String, Object>> earlyWarnings = new ArrayList<>();
        for (Map<String, Object> e : events) {
            String priority = String.valueOf(e.getOrDefault("priority", "Warning")).toUpperCase(Locale.ROOT);
            if (!"CRITICAL".equals(priority) && !"ERROR".equals(priority)) continue;
            earlyWarnings.add(buildEarlyWarningCue(e, priority));
        }

        Map<String, Object> createdIncident = null;
        if (!dryRun && !earlyWarnings.isEmpty()) {
            Nis2IncidentNotificationService incidentSvc = incidentServiceProvider.getIfAvailable();
            if (incidentSvc != null) {
                Map<String, Object> top = earlyWarnings.get(0);
                Map<String, Object> createBody = new LinkedHashMap<>();
                createBody.put("title", top.get("title"));
                createBody.put("severity", top.get("severity"));
                createBody.put("entityType", "ESSENTIAL");
                createBody.put("impactSummary", top.get("summary"));
                createBody.put("source", "FALCO_EARLY_WARNING");
                createdIncident = incidentSvc.createIncident(createBody, tenantId, actor);
            }
            auditService.record("FALCO_NIS2_EARLY_WARNING", actor, "FalcoNis2EarlyWarning", null,
                    "warnings=" + earlyWarnings.size() + " dryRun=false", tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("eventsReceived", events.size());
        out.put("earlyWarningCount", earlyWarnings.size());
        out.put("earlyWarnings", earlyWarnings);
        out.put("createdIncident", createdIncident);
        out.put("wave", 297);
        out.put("cue", CUE);
        return out;
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> resolveEvents(Map<String, Object> body) {
        if (body != null && body.get("events") instanceof List<?> list && !list.isEmpty()) {
            List<Map<String, Object>> out = new ArrayList<>();
            for (Object o : list) {
                if (o instanceof Map<?, ?> m) {
                    Map<String, Object> copy = new LinkedHashMap<>();
                    m.forEach((k, v) -> copy.put(String.valueOf(k), v));
                    out.add(copy);
                }
            }
            if (!out.isEmpty()) return out;
        }
        if (body != null && body.get("alerts") instanceof List<?> alerts && !alerts.isEmpty()) {
            List<Map<String, Object>> out = new ArrayList<>();
            for (Object o : alerts) {
                if (o instanceof Map<?, ?> m) {
                    Map<String, Object> copy = new LinkedHashMap<>();
                    m.forEach((k, v) -> copy.put(String.valueOf(k), v));
                    out.add(copy);
                }
            }
            if (!out.isEmpty()) return out;
        }
        RuntimeIngestService runtime = runtimeIngestProvider.getIfAvailable();
        if (runtime != null) {
            Map<String, Object> ingest = runtime.ingestFalco(seedFalcoPayload());
            if (ingest.get("events") instanceof List<?> ingested) {
                List<Map<String, Object>> out = new ArrayList<>();
                for (Object o : ingested) {
                    if (o instanceof Map<?, ?> m) {
                        Map<String, Object> copy = new LinkedHashMap<>();
                        m.forEach((k, v) -> copy.put(String.valueOf(k), v));
                        out.add(copy);
                    }
                }
            }
        }
        return seedEvents();
    }

    private static List<Map<String, Object>> seedEvents() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(falcoEvent("Critical file below /etc accessed", "CRITICAL", "shell-spawn"));
        out.add(falcoEvent("Unexpected outbound connection", "ERROR", "network-connect"));
        out.add(falcoEvent("Write below /usr/bin", "Warning", "file-write"));
        return out;
    }

    private static Map<String, Object> seedFalcoPayload() {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("events", seedEvents());
        return payload;
    }

    private static Map<String, Object> falcoEvent(String output, String priority, String rule) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("output", output);
        e.put("priority", priority);
        e.put("rule", rule);
        e.put("hostname", "lab-node-01");
        e.put("time", Instant.now().toString());
        return e;
    }

    private static Map<String, Object> buildEarlyWarningCue(Map<String, Object> e, String priority) {
        String rule = String.valueOf(e.getOrDefault("rule", "falco-rule"));
        String output = String.valueOf(e.getOrDefault("output", rule));
        String host = String.valueOf(e.getOrDefault("hostname", "unknown-host"));
        Instant now = Instant.now();

        Map<String, Object> timeline = new LinkedHashMap<>();
        timeline.put("detectedAt", e.getOrDefault("time", now.toString()));
        timeline.put("earlyWarningDueAt", now.plusSeconds(24 * 3600).toString());
        timeline.put("notificationDueAt", now.plusSeconds(72 * 3600).toString());

        Map<String, Object> pack = new LinkedHashMap<>();
        pack.put("title", "Falco early warning: " + rule);
        pack.put("severity", "CRITICAL".equals(priority) ? "CRITICAL" : "HIGH");
        pack.put("entityType", "ESSENTIAL");
        pack.put("summary", output);
        pack.put("hostname", host);
        pack.put("rule", rule);
        pack.put("timeline", timeline);
        pack.put("source", "FALCO");
        pack.put("packType", "NIS2_EARLY_WARNING");
        pack.put("generatedAt", now.toString());
        return pack;
    }
}
