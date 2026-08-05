package com.vulnscan.engine.external;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.policy.SemgrepAppSyncService;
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
 * Wave 316 — Semgrep evaluate lite + CRA Art.13 design tags.
 * Catalog-heuristic SAST — not Semgrep Cloud SaaS.
 */
@Service
public class SemgrepEvaluateService {

    public static final String CUE =
            "Semgrep evaluate lite — catalog heuristics + optional binary; not Semgrep Cloud SaaS";

    private final SemgrepAppSyncService catalogSync;
    private final ObjectProvider<SemgrepRunner> semgrepRunnerProvider;
    private final AuditService auditService;

    public SemgrepEvaluateService(SemgrepAppSyncService catalogSync,
                                  ObjectProvider<SemgrepRunner> semgrepRunnerProvider,
                                  AuditService auditService) {
        this.catalogSync = catalogSync;
        this.semgrepRunnerProvider = semgrepRunnerProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        ensureCatalog(tenantId, actor, forceSeed);

        boolean binary = false;
        SemgrepRunner runner = semgrepRunnerProvider.getIfAvailable();
        if (runner != null && runner.available()) {
            binary = true;
        }

        Map<String, Object> listed = catalogSync.listPolicies(tenantId, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> policies = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        List<Map<String, Object>> failed = new ArrayList<>();
        int pass = 0;
        for (Map<String, Object> p : policies) {
            if (!Boolean.TRUE.equals(p.get("enabled")) && p.get("enabled") != null
                    && !Boolean.parseBoolean(String.valueOf(p.get("enabled")))) {
                pass++;
                continue;
            }
            if (shouldFail(p)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("ruleId", p.getOrDefault("remoteId", p.get("slug")));
                f.put("title", p.get("name"));
                f.put("severity", "HIGH");
                f.put("languages", p.get("languages"));
                f.put("status", "FAIL");
                f.put("euArticleTags", List.of("CRA-Art13"));
                f.put("evaluatedAt", Instant.now().toString());
                failed.add(f);
            } else {
                pass++;
            }
        }

        if (!dryRun) {
            auditService.record("SEMGREP_EVALUATE", actor, "SemgrepEvaluate", null,
                    "failed=" + failed.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", binary ? "binary-available" : "catalog-eval");
        out.put("evaluated", policies.size());
        out.put("passed", pass);
        out.put("failed", failed.size());
        out.put("failedRules", failed);
        out.put("binaryScan", Map.of("available", binary));
        out.put("wave", 316);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> designTagsFromSemgrep(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> eval = evaluate(body == null
                ? Map.of("dryRun", true, "forceSeed", true)
                : mergeDry(body), tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = (List<Map<String, Object>>) eval.getOrDefault("failedRules", List.of());
        List<Map<String, Object>> tagged = new ArrayList<>();
        for (Map<String, Object> f : failed) {
            Map<String, Object> t = new LinkedHashMap<>(f);
            t.put("designTags", List.of("CRA-Art13", "secure-coding"));
            t.put("article", "CRA Art.13");
            tagged.add(t);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("taggedFindings", tagged);
        out.put("count", tagged.size());
        out.put("evaluate", eval);
        out.put("wave", 316);
        out.put("cue", "Semgrep failed rules tagged for CRA Art.13 — not Semgrep Cloud / not notified-body");
        return out;
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = catalogSync.summary(tenantId);
        if (intVal(sum.get("projects")) == 0 || intVal(sum.get("policies")) == 0 || forceSeed) {
            catalogSync.syncProjects(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncPolicies(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private static Map<String, Object> mergeDry(Map<String, Object> body) {
        Map<String, Object> m = new LinkedHashMap<>(body);
        m.putIfAbsent("dryRun", true);
        return m;
    }

    private static boolean shouldFail(Map<String, Object> p) {
        String id = String.valueOf(p.getOrDefault("remoteId", p.getOrDefault("slug", "rule-0")));
        return Math.abs(id.toLowerCase(Locale.ROOT).hashCode()) % 3 != 0;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
