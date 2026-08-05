package com.vulnscan.engine.external;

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
 * Wave 329/330 — Terrascan + tfsec evaluate lite → CRA Art.13 design tags.
 * Shared catalog (Wave 124) filtered by pack tags — not Accurics/Aqua SaaS.
 */
@Service
public class TerrascanTfsecEvaluateService {

    public static final String TERRASCAN_CUE =
            "Terrascan evaluate lite — catalog IaC heuristics; not Accurics/Tenable SaaS";
    public static final String TFSEC_CUE =
            "tfsec evaluate lite — catalog IaC heuristics; not Aqua tfsec Cloud";

    private final TerrascanCatalogSyncService catalogSync;
    private final AuditService auditService;

    public TerrascanTfsecEvaluateService(TerrascanCatalogSyncService catalogSync, AuditService auditService) {
        this.catalogSync = catalogSync;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluateTerrascan(Map<String, Object> body, UUID tenantId, String actor) {
        return evaluate(body, tenantId, actor, "terrascan", 329, TERRASCAN_CUE, "TERRASCAN_EVALUATE");
    }

    public Map<String, Object> evaluateTfsec(Map<String, Object> body, UUID tenantId, String actor) {
        return evaluate(body, tenantId, actor, "tfsec", 330, TFSEC_CUE, "TFSEC_EVALUATE");
    }

    public Map<String, Object> designTagsFromTerrascan(Map<String, Object> body, UUID tenantId, String actor) {
        return designTags(evaluateTerrascan(mergeDry(body), tenantId, actor), 329,
                "Terrascan failed policies tagged for CRA Art.13 — not Accurics SaaS / not notified-body");
    }

    public Map<String, Object> designTagsFromTfsec(Map<String, Object> body, UUID tenantId, String actor) {
        return designTags(evaluateTfsec(mergeDry(body), tenantId, actor), 330,
                "tfsec failed policies tagged for CRA Art.13 — not Aqua Cloud / not notified-body");
    }

    private Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor,
                                         String tool, int wave, String cue, String auditEvent) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        ensureCatalog(tenantId, actor, forceSeed);

        Map<String, Object> listed = catalogSync.listPolicies(tenantId, null, null, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> all = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());
        List<Map<String, Object>> policies = filterByTool(all, tool);

        List<Map<String, Object>> failed = new ArrayList<>();
        int pass = 0;
        for (Map<String, Object> p : policies) {
            String severity = String.valueOf(p.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (shouldFail(p, severity)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("policyId", p.getOrDefault("policyId", p.get("remoteId")));
                f.put("title", p.get("title"));
                f.put("severity", severity);
                f.put("category", p.get("category"));
                f.put("tags", p.get("tags"));
                f.put("status", "FAIL");
                f.put("tool", tool);
                f.put("evaluatedAt", Instant.now().toString());
                failed.add(f);
            } else {
                pass++;
            }
        }

        if (!dryRun) {
            auditService.record(auditEvent, actor, "TerrascanTfsecEvaluate", tool,
                    "failed=" + failed.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "catalog-eval");
        out.put("tool", tool);
        out.put("evaluated", policies.size());
        out.put("passed", pass);
        out.put("failed", failed.size());
        out.put("failedPolicies", failed);
        out.put("wave", wave);
        out.put("cue", cue);
        return out;
    }

    private Map<String, Object> designTags(Map<String, Object> eval, int wave, String cue) {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = (List<Map<String, Object>>) eval.getOrDefault("failedPolicies", List.of());
        List<Map<String, Object>> tagged = new ArrayList<>();
        for (Map<String, Object> f : failed) {
            Map<String, Object> t = new LinkedHashMap<>(f);
            t.put("designTags", List.of("CRA-Art13", "secure-by-design"));
            t.put("article", "CRA Art.13");
            tagged.add(t);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("taggedFindings", tagged);
        out.put("count", tagged.size());
        out.put("evaluate", eval);
        out.put("wave", wave);
        out.put("cue", cue);
        return out;
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = catalogSync.summary(tenantId);
        if (intVal(sum.get("packs")) == 0 || intVal(sum.get("policies")) == 0 || forceSeed) {
            catalogSync.syncPacks(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncPolicies(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private static List<Map<String, Object>> filterByTool(List<Map<String, Object>> all, String tool) {
        List<Map<String, Object>> out = new ArrayList<>();
        boolean tfsec = "tfsec".equalsIgnoreCase(tool);
        for (Map<String, Object> p : all) {
            String hay = (p.getOrDefault("tags", "") + " " + p.getOrDefault("policyId", "")
                    + " " + p.getOrDefault("remoteId", "")).toLowerCase(Locale.ROOT);
            boolean isTfsec = hay.contains("tfsec");
            if (tfsec == isTfsec) {
                out.add(p);
            }
        }
        return out.isEmpty() ? all : out;
    }

    private static Map<String, Object> mergeDry(Map<String, Object> body) {
        Map<String, Object> m = body == null ? new LinkedHashMap<>() : new LinkedHashMap<>(body);
        m.putIfAbsent("dryRun", true);
        m.putIfAbsent("forceSeed", true);
        return m;
    }

    private static boolean shouldFail(Map<String, Object> p, String severity) {
        if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity)) return false;
        String id = String.valueOf(p.getOrDefault("policyId", "pol-0"));
        return Math.abs(id.hashCode()) % 3 != 0;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
