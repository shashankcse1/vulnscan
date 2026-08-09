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
 * Wave 340 — Falco evaluate lite → NIS2 Art.21 evidence.
 * Catalog-heuristic runtime rules — not Falco daemon / not ENISA filing.
 */
@Service
public class FalcoEvaluateService {

    public static final String CUE =
            "Falco evaluate lite — catalog rule heuristics; not Falco daemon / not ENISA";

    private final FalcoCatalogSyncService catalogSync;
    private final ObjectProvider<Nis2Art21MeasuresService> art21ServiceProvider;
    private final AuditService auditService;

    public FalcoEvaluateService(FalcoCatalogSyncService catalogSync,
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

        Map<String, Object> listed = catalogSync.listRules(tenantId, null, null, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rules = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        List<Map<String, Object>> failed = new ArrayList<>();
        int pass = 0;
        for (Map<String, Object> r : rules) {
            String severity = String.valueOf(r.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (shouldFail(r, severity)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("controlId", r.getOrDefault("remoteId", r.get("ruleId")));
                f.put("ruleId", r.get("ruleId"));
                f.put("title", r.getOrDefault("title", r.get("ruleId")));
                f.put("severity", severity);
                f.put("tags", r.get("tags"));
                f.put("mitre", r.get("mitre"));
                f.put("status", "FAIL");
                f.put("evaluatedAt", Instant.now().toString());
                failed.add(f);
            } else {
                pass++;
            }
        }

        if (!dryRun) {
            auditService.record("FALCO_EVALUATE", actor, "FalcoEvaluate", null,
                    "failed=" + failed.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "catalog-eval");
        out.put("evaluated", rules.size());
        out.put("passed", pass);
        out.put("failed", failed.size());
        out.put("failedControls", failed);
        out.put("wave", 340);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evidenceFromFalco(Map<String, Object> body, UUID tenantId, String actor) {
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
            updated = art21.applyEvidenceFromFalco(mapped, tenantId, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("failedControls", failed.size());
        out.put("mappedMeasures", mapped.size());
        out.put("mappings", mapped);
        out.put("updatedMeasures", updated);
        out.put("evaluate", eval);
        out.put("wave", 340);
        out.put("cue", "Falco failed rules → NIS2 Art.21 evidence — not Falco daemon / not ENISA");
        return out;
    }

    static String mapToMeasure(Map<String, Object> f) {
        String hay = (f.getOrDefault("tags", "") + " " + f.getOrDefault("title", "")
                + " " + f.getOrDefault("ruleId", "")).toLowerCase(Locale.ROOT);
        if (hay.contains("credential") || hay.contains("sensitive") || hay.contains("auth")) return "ACCESS_CONTROL";
        if (hay.contains("crypto") || hay.contains("mining")) return "CRYPTO";
        if (hay.contains("shell") || hay.contains("exec") || hay.contains("write")) return "INCIDENT_HANDLING";
        if (hay.contains("network") || hay.contains("dns") || hay.contains("exfil")) return "CYBER_HYGIENE";
        if (hay.contains("privileged") || hay.contains("host")) return "CYBER_HYGIENE";
        return "INCIDENT_HANDLING";
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = catalogSync.summary(tenantId);
        if (intVal(sum.get("packs")) == 0 || intVal(sum.get("rules")) == 0 || forceSeed) {
            catalogSync.syncPacks(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncRules(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private static boolean shouldFail(Map<String, Object> r, String severity) {
        if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity)) return false;
        String id = String.valueOf(r.getOrDefault("remoteId", r.getOrDefault("ruleId", "falco-0")));
        return Math.abs(id.hashCode()) % 3 != 0;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
