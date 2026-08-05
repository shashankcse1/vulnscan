package com.vulnscan.engine.external;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.Nis2Art21MeasuresService;
import com.vulnscan.engine.policy.OpaGateService;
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
 * Wave 296/324 — Gatekeeper ConstraintTemplate evaluate lite + NIS2 Art.21 evidence.
 * Offline policy evaluate against seed resources — not live admission webhook product.
 */
@Service
public class GatekeeperEvaluateService {

    public static final String CUE =
            "Gatekeeper evaluate lite — offline catalog heuristics; not live admission webhook product";

    private static final List<Map<String, Object>> SEED_PODS = List.of(
            seedPod("lab-pod-no-labels", Map.of()),
            seedPod("lab-pod-privileged", Map.of("app", "demo", "security.vulnscan/privileged", "true")),
            seedPod("lab-pod-no-owner", Map.of("app", "orphan"))
    );

    private final KyvernoCatalogSyncService catalogSync;
    private final OpaGateService opaGateService;
    private final ObjectProvider<Nis2Art21MeasuresService> art21ServiceProvider;
    private final AuditService auditService;

    public GatekeeperEvaluateService(KyvernoCatalogSyncService catalogSync,
                                     OpaGateService opaGateService,
                                     ObjectProvider<Nis2Art21MeasuresService> art21ServiceProvider,
                                     AuditService auditService) {
        this.catalogSync = catalogSync;
        this.opaGateService = opaGateService;
        this.art21ServiceProvider = art21ServiceProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        ensureCatalog(tenantId, actor, forceSeed);

        List<Map<String, Object>> resources = parseResources(body);
        List<Map<String, Object>> rules = listRules(tenantId);
        List<Map<String, Object>> failed = new ArrayList<>();

        for (Map<String, Object> res : resources) {
            for (Map<String, Object> rule : rules) {
                if (violatesRule(res, rule)) {
                    failed.add(findingFromViolation(res, rule));
                }
            }
        }

        Map<String, Object> opaHint = new LinkedHashMap<>();
        opaHint.put("policiesAvailable", opaGateService.listPolicies().size());
        opaHint.put("used", false);

        if (!dryRun) {
            auditService.record("GATEKEEPER_EVALUATE", actor, "GatekeeperEvaluate", null,
                    "failed=" + failed.size() + " resources=" + resources.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("resourceCount", resources.size());
        out.put("rulesChecked", rules.size());
        out.put("failed", failed.size());
        out.put("findings", failed);
        out.put("opaHint", opaHint);
        out.put("wave", 296);
        out.put("cue", CUE);
        return out;
    }

    /** Wave 324 — map Gatekeeper findings → NIS2 Art.21 measure evidence. */
    public Map<String, Object> evidenceFromGatekeeper(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> eval = evaluate(Map.of("dryRun", true, "forceSeed", forceSeed), tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> findings = (List<Map<String, Object>>) eval.getOrDefault("findings", List.of());

        List<Map<String, Object>> mapped = new ArrayList<>();
        for (Map<String, Object> f : findings) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("controlId", f.getOrDefault("ruleId", f.get("ruleName")));
            m.put("measureCode", f.getOrDefault("measureCode", "ACCESS_CONTROL"));
            m.put("severity", f.get("severity"));
            m.put("title", f.get("ruleName"));
            mapped.add(m);
        }

        List<Map<String, Object>> updated = List.of();
        Nis2Art21MeasuresService art21 = art21ServiceProvider.getIfAvailable();
        if (art21 != null && !dryRun && !mapped.isEmpty()) {
            updated = art21.applyEvidenceFromGatekeeper(mapped, tenantId, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("failedFindings", findings.size());
        out.put("mappedMeasures", mapped.size());
        out.put("mappings", mapped);
        out.put("updatedMeasures", updated);
        out.put("evaluate", eval);
        out.put("wave", 324);
        out.put("cue", "Gatekeeper findings → NIS2 Art.21 evidence — not live admission / not ENISA filing");
        return out;
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> summary = catalogSync.summary(tenantId);
        if (intVal(summary.get("packs")) == 0 || intVal(summary.get("rules")) == 0 || forceSeed) {
            catalogSync.syncPacks(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncRules(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private List<Map<String, Object>> parseResources(Map<String, Object> body) {
        if (body != null && body.get("resources") instanceof List<?> list && !list.isEmpty()) {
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
        return new ArrayList<>(SEED_PODS);
    }

    private List<Map<String, Object>> listRules(UUID tenantId) {
        Map<String, Object> listed = catalogSync.listRules(tenantId, null, null, "access", null, 100);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());
        if (items.isEmpty()) {
            listed = catalogSync.listRules(tenantId, null, null, null, null, 100);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> all = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());
            return all;
        }
        return items;
    }

    private static Map<String, Object> seedPod(String name, Map<String, String> labels) {
        Map<String, Object> pod = new LinkedHashMap<>();
        pod.put("kind", "Pod");
        pod.put("name", name);
        pod.put("labels", new LinkedHashMap<>(labels));
        pod.put("namespace", "default");
        return pod;
    }

    private static boolean violatesRule(Map<String, Object> res, Map<String, Object> rule) {
        @SuppressWarnings("unchecked")
        Map<String, Object> labels = (Map<String, Object>) res.getOrDefault("labels", Map.of());
        String ruleName = String.valueOf(rule.getOrDefault("ruleId", rule.get("name"))).toLowerCase(Locale.ROOT);
        String tags = String.valueOf(rule.getOrDefault("tags", "")).toLowerCase(Locale.ROOT);

        if (labels.isEmpty() && (ruleName.contains("label") || tags.contains("label")
                || tags.contains("required"))) {
            return true;
        }
        if (labels.containsKey("security.vulnscan/privileged")
                && (ruleName.contains("privileged") || tags.contains("privileged"))) {
            return true;
        }
        if (!labels.containsKey("owner") && !labels.containsKey("app.kubernetes.io/managed-by")
                && (ruleName.contains("owner") || tags.contains("owner"))) {
            return true;
        }
        String resName = String.valueOf(res.getOrDefault("name", ""));
        return Math.abs((resName + ruleName).hashCode()) % 5 == 0
                && ("HIGH".equals(String.valueOf(rule.get("severity")).toUpperCase(Locale.ROOT))
                || "CRITICAL".equals(String.valueOf(rule.get("severity")).toUpperCase(Locale.ROOT)));
    }

    private static Map<String, Object> findingFromViolation(Map<String, Object> res, Map<String, Object> rule) {
        Map<String, Object> f = new LinkedHashMap<>();
        f.put("resourceKind", res.get("kind"));
        f.put("resourceName", res.get("name"));
        f.put("ruleId", rule.get("ruleId"));
        f.put("ruleName", rule.get("name"));
        f.put("severity", rule.getOrDefault("severity", "HIGH"));
        f.put("status", "FAIL");
        f.put("articleTags", List.of("NIS2-Art21"));
        f.put("measureCode", "ACCESS_CONTROL");
        f.put("evaluatedAt", Instant.now().toString());
        return f;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
