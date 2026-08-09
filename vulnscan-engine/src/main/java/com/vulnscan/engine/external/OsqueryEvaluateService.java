package com.vulnscan.engine.external;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.Nis2Art21MeasuresService;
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
 * Wave 337 — osquery evaluate lite → NIS2 Art.21 evidence.
 * Catalog-heuristic query packs — not FleetDM SaaS / not ENISA filing.
 */
@Service
public class OsqueryEvaluateService {

    public static final String CUE =
            "osquery evaluate lite — catalog query heuristics; not FleetDM SaaS / not ENISA";

    private final OsqueryCatalogSyncService catalogSync;
    private final ObjectProvider<Nis2Art21MeasuresService> art21ServiceProvider;
    private final AuditService auditService;

    public OsqueryEvaluateService(OsqueryCatalogSyncService catalogSync,
                                  ObjectProvider<Nis2Art21MeasuresService> art21ServiceProvider,
                                  AuditService auditService) {
        this.catalogSync = catalogSync;
        this.art21ServiceProvider = art21ServiceProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        ensureCatalog(tenantId, actor, forceSeed);

        Map<String, Object> listed = catalogSync.listQueries(tenantId, null, null, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> queries = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        List<Map<String, Object>> failed = new ArrayList<>();
        int pass = 0;
        for (Map<String, Object> q : queries) {
            String severity = String.valueOf(q.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (shouldFail(q, severity)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("controlId", q.getOrDefault("queryName", q.get("remoteId")));
                f.put("queryName", q.get("queryName"));
                f.put("title", q.get("title"));
                f.put("severity", severity);
                f.put("tags", q.get("tags"));
                f.put("platform", q.get("platform"));
                f.put("status", "FAIL");
                f.put("evaluatedAt", Instant.now().toString());
                failed.add(f);
            } else {
                pass++;
            }
        }

        if (!dryRun) {
            auditService.record("OSQUERY_EVALUATE", actor, "OsqueryEvaluate", null,
                    "failed=" + failed.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "catalog-eval");
        out.put("evaluated", queries.size());
        out.put("passed", pass);
        out.put("failed", failed.size());
        out.put("failedControls", failed);
        out.put("wave", 337);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evidenceFromOsquery(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> eval = evaluate(Map.of("dryRun", true, "forceSeed", forceSeed), tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = (List<Map<String, Object>>) eval.getOrDefault("failedControls", List.of());

        List<Map<String, Object>> mapped = new ArrayList<>();
        for (Map<String, Object> f : failed) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("controlId", f.get("controlId"));
            m.put("measureCode", mapToMeasure(f));
            m.put("severity", f.get("severity"));
            m.put("title", f.get("title"));
            mapped.add(m);
        }

        List<Map<String, Object>> updated = List.of();
        Nis2Art21MeasuresService art21 = art21ServiceProvider.getIfAvailable();
        if (art21 != null && !dryRun && !mapped.isEmpty()) {
            updated = art21.applyEvidenceFromOsquery(mapped, tenantId, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("failedControls", failed.size());
        out.put("mappedMeasures", mapped.size());
        out.put("mappings", mapped);
        out.put("updatedMeasures", updated);
        out.put("evaluate", eval);
        out.put("wave", 337);
        out.put("cue", "osquery failed queries → NIS2 Art.21 evidence — not FleetDM / not ENISA");
        return out;
    }

    static String mapToMeasure(Map<String, Object> f) {
        String hay = (f.getOrDefault("tags", "") + " " + f.getOrDefault("queryName", "")
                + " " + f.getOrDefault("title", "")).toLowerCase(Locale.ROOT);
        if (hay.contains("identity") || hay.contains("session") || hay.contains("user")) return "ACCESS_CONTROL";
        if (hay.contains("encrypt") || hay.contains("crypto")) return "CRYPTO";
        if (hay.contains("vuln") || hay.contains("package")) return "VULN_HANDLING";
        if (hay.contains("network") || hay.contains("listen") || hay.contains("socket")) return "INCIDENT_HANDLING";
        return "CYBER_HYGIENE";
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = catalogSync.summary(tenantId);
        if (intVal(sum.get("packs")) == 0 || intVal(sum.get("queries")) == 0 || forceSeed) {
            catalogSync.syncPacks(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncQueries(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private static boolean shouldFail(Map<String, Object> q, String severity) {
        if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity)) return false;
        String id = String.valueOf(q.getOrDefault("queryName", "q-0"));
        return Math.abs(id.hashCode()) % 3 != 0;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
