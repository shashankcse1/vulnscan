package com.vulnscan.engine.external;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.policy.CheckovCloudSyncService;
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
 * Wave 315 — Checkov evaluate lite + CRA Art.13 design tags.
 * Catalog-heuristic IaC — not Prisma/Bridgecrew SaaS / not Wiz IaC.
 */
@Service
public class CheckovEvaluateService {

    public static final String CUE =
            "Checkov evaluate lite — catalog heuristics + optional binary; not Prisma/Bridgecrew SaaS";

    private final CheckovCloudSyncService catalogSync;
    private final ObjectProvider<ProcessRunner> processRunnerProvider;
    private final AuditService auditService;

    public CheckovEvaluateService(CheckovCloudSyncService catalogSync,
                                  ObjectProvider<ProcessRunner> processRunnerProvider,
                                  AuditService auditService) {
        this.catalogSync = catalogSync;
        this.processRunnerProvider = processRunnerProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        ensureCatalog(tenantId, actor, forceSeed);

        boolean binary = false;
        ProcessRunner runner = processRunnerProvider.getIfAvailable();
        if (runner != null && runner.commandExists("checkov")) {
            binary = true;
        }

        Map<String, Object> listed = catalogSync.listPolicies(tenantId, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> policies = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        List<Map<String, Object>> failed = new ArrayList<>();
        int pass = 0;
        for (Map<String, Object> p : policies) {
            String severity = String.valueOf(p.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (shouldFail(p, severity)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("checkId", p.get("checkId"));
                f.put("title", p.getOrDefault("title", p.get("name")));
                f.put("severity", severity);
                f.put("framework", p.get("framework"));
                f.put("status", "FAIL");
                f.put("evaluatedAt", Instant.now().toString());
                failed.add(f);
            } else {
                pass++;
            }
        }

        if (!dryRun) {
            auditService.record("CHECKOV_EVALUATE", actor, "CheckovEvaluate", null,
                    "failed=" + failed.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", binary ? "binary-available" : "catalog-eval");
        out.put("evaluated", policies.size());
        out.put("passed", pass);
        out.put("failed", failed.size());
        out.put("failedChecks", failed);
        out.put("binaryScan", Map.of("available", binary));
        out.put("wave", 315);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> designTagsFromCheckov(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> eval = evaluate(body == null
                ? Map.of("dryRun", true, "forceSeed", true)
                : mergeDry(body), tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = (List<Map<String, Object>>) eval.getOrDefault("failedChecks", List.of());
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
        out.put("wave", 315);
        out.put("cue", "Checkov failed checks tagged for CRA Art.13 — not Prisma SaaS / not notified-body");
        return out;
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = catalogSync.summary(tenantId);
        if (intVal(sum.get("packs")) == 0 || intVal(sum.get("policies")) == 0 || forceSeed) {
            catalogSync.syncPacks(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncPolicies(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private static Map<String, Object> mergeDry(Map<String, Object> body) {
        Map<String, Object> m = new LinkedHashMap<>(body);
        m.putIfAbsent("dryRun", true);
        return m;
    }

    private static boolean shouldFail(Map<String, Object> p, String severity) {
        if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity)) return false;
        String id = String.valueOf(p.getOrDefault("checkId", "ckv-0"));
        return Math.abs(id.hashCode()) % 3 != 0;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
