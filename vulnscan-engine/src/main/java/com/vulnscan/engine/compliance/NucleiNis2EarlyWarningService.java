package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.policy.NucleiCloudSyncService;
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
 * Wave 333 — Nuclei → NIS2 Art.23 early-warning deepen (Falco Wave 297 peer).
 * Catalog/seed findings → draft early-warning — not ProjectDiscovery Cloud / not CSIRT portal.
 */
@Service
public class NucleiNis2EarlyWarningService {

    public static final String CUE =
            "Nuclei → NIS2 Art.23 early-warning cue lite — not PD Cloud / not national CSIRT portal";

    private final ObjectProvider<NucleiCloudSyncService> nucleiCatalogProvider;
    private final ObjectProvider<Nis2IncidentNotificationService> incidentServiceProvider;
    private final AuditService auditService;

    public NucleiNis2EarlyWarningService(ObjectProvider<NucleiCloudSyncService> nucleiCatalogProvider,
                                         ObjectProvider<Nis2IncidentNotificationService> incidentServiceProvider,
                                         AuditService auditService) {
        this.nucleiCatalogProvider = nucleiCatalogProvider;
        this.incidentServiceProvider = incidentServiceProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> fromNuclei(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> findings = resolveFindings(body, tenantId, actor, forceSeed);
        List<Map<String, Object>> earlyWarnings = new ArrayList<>();
        for (Map<String, Object> f : findings) {
            String severity = String.valueOf(f.getOrDefault("severity", "info")).toUpperCase(Locale.ROOT);
            if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity) && !"ERROR".equals(severity)) continue;
            earlyWarnings.add(buildEarlyWarningCue(f, severity));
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
                createBody.put("source", "NUCLEI_EARLY_WARNING");
                createdIncident = incidentSvc.createIncident(createBody, tenantId, actor);
            }
            auditService.record("NUCLEI_NIS2_EARLY_WARNING", actor, "NucleiNis2EarlyWarning", null,
                    "warnings=" + earlyWarnings.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("findingsReceived", findings.size());
        out.put("earlyWarningCount", earlyWarnings.size());
        out.put("earlyWarnings", earlyWarnings);
        out.put("createdIncident", createdIncident);
        out.put("wave", 333);
        out.put("cue", CUE);
        return out;
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> resolveFindings(Map<String, Object> body, UUID tenantId,
                                                      String actor, boolean forceSeed) {
        if (body != null && body.get("findings") instanceof List<?> list && !list.isEmpty()) {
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
        NucleiCloudSyncService catalog = nucleiCatalogProvider.getIfAvailable();
        if (catalog != null) {
            Map<String, Object> sum = catalog.summary(tenantId);
            if (intVal(sum.get("templates")) == 0 || forceSeed) {
                catalog.syncTemplatesets(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
                catalog.syncTemplates(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            }
            Map<String, Object> listed = catalog.listTemplates(tenantId, null, null, 50);
            List<Map<String, Object>> items = listed.get("items") instanceof List<?> l
                    ? (List<Map<String, Object>>) l : List.of();
            if (!items.isEmpty()) {
                List<Map<String, Object>> out = new ArrayList<>();
                for (Map<String, Object> t : items) {
                    Map<String, Object> f = new LinkedHashMap<>();
                    f.put("templateId", t.getOrDefault("remoteId", t.get("id")));
                    f.put("title", t.getOrDefault("name", t.get("remoteId")));
                    f.put("severity", t.getOrDefault("severity", "info"));
                    f.put("tags", t.get("tags"));
                    out.add(f);
                }
                return out;
            }
        }
        return seedFindings();
    }

    private static List<Map<String, Object>> seedFindings() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(Map.of("templateId", "cve-2024-critical", "title", "Critical exposure via Nuclei",
                "severity", "CRITICAL", "tags", "cve,exposure"));
        out.add(Map.of("templateId", "misconfig-admin", "title", "Admin panel exposed",
                "severity", "HIGH", "tags", "misconfig"));
        out.add(Map.of("templateId", "info-tech", "title", "Tech detect",
                "severity", "INFO", "tags", "tech"));
        return out;
    }

    private static Map<String, Object> buildEarlyWarningCue(Map<String, Object> f, String severity) {
        Instant now = Instant.now();
        Map<String, Object> cue = new LinkedHashMap<>();
        cue.put("title", "Nuclei Art.23 early-warning: " + f.getOrDefault("title", "finding"));
        cue.put("severity", severity);
        cue.put("entityType", "ESSENTIAL");
        cue.put("summary", "Nuclei template " + f.getOrDefault("templateId", "unknown")
                + " indicates potential significant incident — draft 24h early-warning cue");
        cue.put("source", "NUCLEI_EARLY_WARNING");
        cue.put("article", "NIS2 Art.23");
        Map<String, Object> timeline = new LinkedHashMap<>();
        timeline.put("detectedAt", now.toString());
        timeline.put("earlyWarningDueAt", now.plusSeconds(24 * 3600).toString());
        cue.put("timeline", timeline);
        return cue;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
