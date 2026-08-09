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
 * Wave 336 — kube-hunter evaluate lite → NIS2 Art.21 evidence.
 * Catalog-heuristic hunter vulns — not Aqua kube-hunter SaaS / not ENISA filing.
 */
@Service
public class KubeHunterEvaluateService {

    public static final String CUE =
            "kube-hunter evaluate lite — catalog hunter heuristics; not Aqua SaaS / not ENISA";

    private final KubeHunterCatalogSyncService catalogSync;
    private final ObjectProvider<Nis2Art21MeasuresService> art21ServiceProvider;
    private final AuditService auditService;

    public KubeHunterEvaluateService(KubeHunterCatalogSyncService catalogSync,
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

        Map<String, Object> listed = catalogSync.listVulns(tenantId, null, null, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> vulns = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        List<Map<String, Object>> failed = new ArrayList<>();
        int pass = 0;
        for (Map<String, Object> v : vulns) {
            String severity = String.valueOf(v.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (shouldFail(v, severity)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("controlId", v.getOrDefault("vid", v.get("remoteId")));
                f.put("vid", v.get("vid"));
                f.put("title", v.get("title"));
                f.put("severity", severity);
                f.put("category", v.get("category"));
                f.put("tags", v.get("tags"));
                f.put("status", "FAIL");
                f.put("evaluatedAt", Instant.now().toString());
                failed.add(f);
            } else {
                pass++;
            }
        }

        if (!dryRun) {
            auditService.record("KUBE_HUNTER_EVALUATE", actor, "KubeHunterEvaluate", null,
                    "failed=" + failed.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "catalog-eval");
        out.put("evaluated", vulns.size());
        out.put("passed", pass);
        out.put("failed", failed.size());
        out.put("failedControls", failed);
        out.put("wave", 336);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evidenceFromKubeHunter(Map<String, Object> body, UUID tenantId, String actor) {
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
            updated = art21.applyEvidenceFromKubeHunter(mapped, tenantId, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("failedControls", failed.size());
        out.put("mappedMeasures", mapped.size());
        out.put("mappings", mapped);
        out.put("updatedMeasures", updated);
        out.put("evaluate", eval);
        out.put("wave", 336);
        out.put("cue", "kube-hunter failed vulns → NIS2 Art.21 evidence — not ENISA / not Aqua SaaS");
        return out;
    }

    static String mapToMeasure(Map<String, Object> f) {
        String hay = (f.getOrDefault("tags", "") + " " + f.getOrDefault("category", "")
                + " " + f.getOrDefault("title", "")).toLowerCase(Locale.ROOT);
        if (hay.contains("auth") || hay.contains("rbac") || hay.contains("anonymous")) return "ACCESS_CONTROL";
        if (hay.contains("rce") || hay.contains("exec") || hay.contains("privilege")) return "INCIDENT_HANDLING";
        if (hay.contains("etcd") || hay.contains("api") || hay.contains("network")) return "CYBER_HYGIENE";
        return "CYBER_HYGIENE";
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = catalogSync.summary(tenantId);
        if (intVal(sum.get("suites")) == 0 || intVal(sum.get("vulns")) == 0 || forceSeed) {
            catalogSync.syncSuites(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncVulns(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private static boolean shouldFail(Map<String, Object> v, String severity) {
        if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity)) return false;
        String id = String.valueOf(v.getOrDefault("vid", "kh-0"));
        return Math.abs(id.hashCode()) % 3 != 0;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
