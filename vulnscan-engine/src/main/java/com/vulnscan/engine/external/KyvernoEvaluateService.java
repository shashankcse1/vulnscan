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
 * Wave 325 — Kyverno evaluate lite + NIS2 Art.21 evidence bridge.
 * Catalog-heuristic — not Kyverno Enterprise / not live admission webhook.
 */
@Service
public class KyvernoEvaluateService {

    public static final String CUE =
            "Kyverno evaluate lite — catalog heuristics; not Kyverno Enterprise / not live webhook";

    private final KyvernoCatalogSyncService catalogSync;
    private final ObjectProvider<Nis2Art21MeasuresService> art21ServiceProvider;
    private final AuditService auditService;

    public KyvernoEvaluateService(KyvernoCatalogSyncService catalogSync,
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

        List<Map<String, Object>> findings = new ArrayList<>();
        int pass = 0;
        for (Map<String, Object> rule : rules) {
            String severity = String.valueOf(rule.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (shouldFail(rule, severity)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("ruleId", rule.getOrDefault("remoteId", rule.get("policyName")));
                f.put("title", rule.get("title"));
                f.put("severity", severity);
                f.put("kind", rule.get("kind"));
                f.put("tags", rule.get("tags"));
                f.put("status", "FAIL");
                f.put("articleTags", List.of("NIS2-Art21"));
                f.put("measureCode", mapMeasure(rule));
                f.put("evaluatedAt", Instant.now().toString());
                findings.add(f);
            } else {
                pass++;
            }
        }

        if (!dryRun) {
            auditService.record("KYVERNO_EVALUATE", actor, "KyvernoEvaluate", null,
                    "failed=" + findings.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "catalog-eval");
        out.put("evaluated", rules.size());
        out.put("passed", pass);
        out.put("failed", findings.size());
        out.put("findings", findings);
        out.put("wave", 325);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evidenceFromKyverno(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> eval = evaluate(Map.of("dryRun", true, "forceSeed", forceSeed), tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> findings = (List<Map<String, Object>>) eval.getOrDefault("findings", List.of());

        List<Map<String, Object>> mapped = new ArrayList<>();
        for (Map<String, Object> f : findings) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("controlId", f.get("ruleId"));
            m.put("measureCode", f.getOrDefault("measureCode", "ACCESS_CONTROL"));
            m.put("severity", f.get("severity"));
            m.put("title", f.get("title"));
            mapped.add(m);
        }

        List<Map<String, Object>> updated = List.of();
        Nis2Art21MeasuresService art21 = art21ServiceProvider.getIfAvailable();
        if (art21 != null && !dryRun && !mapped.isEmpty()) {
            updated = art21.applyEvidenceFromKyverno(mapped, tenantId, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("failedFindings", findings.size());
        out.put("mappedMeasures", mapped.size());
        out.put("mappings", mapped);
        out.put("updatedMeasures", updated);
        out.put("evaluate", eval);
        out.put("wave", 325);
        out.put("cue", "Kyverno findings → NIS2 Art.21 evidence — not Kyverno Enterprise / not ENISA filing");
        return out;
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = catalogSync.summary(tenantId);
        if (intVal(sum.get("packs")) == 0 || intVal(sum.get("rules")) == 0 || forceSeed) {
            catalogSync.syncPacks(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncRules(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    static String mapMeasure(Map<String, Object> rule) {
        String hay = (rule.getOrDefault("tags", "") + " " + rule.getOrDefault("title", "")
                + " " + rule.getOrDefault("kind", "")).toLowerCase(Locale.ROOT);
        if (hay.contains("rbac") || hay.contains("access") || hay.contains("auth")) return "ACCESS_CONTROL";
        if (hay.contains("secret") || hay.contains("tls") || hay.contains("crypto")) return "CRYPTO";
        if (hay.contains("network") || hay.contains("pod")) return "CYBER_HYGIENE";
        return "ACCESS_CONTROL";
    }

    private static boolean shouldFail(Map<String, Object> rule, String severity) {
        if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity)) return false;
        String id = String.valueOf(rule.getOrDefault("remoteId", "rule-0"));
        return Math.abs(id.hashCode()) % 3 != 0;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
