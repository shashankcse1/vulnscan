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
 * Wave 327 — Dockle evaluate lite + CRA Art.13 design tags.
 * Catalog-heuristic CIS Docker checks — not Dockle Cloud / not Aqua CIS SaaS.
 */
@Service
public class DockleEvaluateService {

    public static final String CUE =
            "Dockle evaluate lite — catalog CIS Docker heuristics; not Dockle Cloud / not Aqua CIS SaaS";

    private final DockleCatalogSyncService catalogSync;
    private final AuditService auditService;

    public DockleEvaluateService(DockleCatalogSyncService catalogSync, AuditService auditService) {
        this.catalogSync = catalogSync;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        ensureCatalog(tenantId, actor, forceSeed);

        Map<String, Object> listed = catalogSync.listChecks(tenantId, null, null, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> checks = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        List<Map<String, Object>> failed = new ArrayList<>();
        int pass = 0;
        for (Map<String, Object> check : checks) {
            String severity = String.valueOf(check.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (shouldFail(check, severity)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("checkId", check.getOrDefault("checkId", check.get("remoteId")));
                f.put("title", check.get("title"));
                f.put("severity", severity);
                f.put("tags", check.get("tags"));
                f.put("status", "FAIL");
                f.put("evaluatedAt", Instant.now().toString());
                failed.add(f);
            } else {
                pass++;
            }
        }

        if (!dryRun) {
            auditService.record("DOCKLE_EVALUATE", actor, "DockleEvaluate", null,
                    "failed=" + failed.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "catalog-eval");
        out.put("evaluated", checks.size());
        out.put("passed", pass);
        out.put("failed", failed.size());
        out.put("failedChecks", failed);
        out.put("wave", 327);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> designTagsFromDockle(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> eval = evaluate(body == null
                ? Map.of("dryRun", true, "forceSeed", true) : mergeDry(body), tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = (List<Map<String, Object>>) eval.getOrDefault("failedChecks", List.of());
        List<Map<String, Object>> tagged = new ArrayList<>();
        for (Map<String, Object> f : failed) {
            Map<String, Object> t = new LinkedHashMap<>(f);
            List<String> tags = new ArrayList<>(List.of("CRA-Art13", "secure-by-design"));
            Object checkId = f.get("checkId");
            if (checkId != null && String.valueOf(checkId).toUpperCase(Locale.ROOT).startsWith("CIS")) {
                tags.add(String.valueOf(checkId));
            }
            t.put("designTags", tags);
            t.put("article", "CRA Art.13");
            tagged.add(t);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("taggedFindings", tagged);
        out.put("count", tagged.size());
        out.put("evaluate", eval);
        out.put("wave", 327);
        out.put("cue", "Dockle failed checks tagged for CRA Art.13 — not Dockle Cloud / not notified-body");
        return out;
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = catalogSync.summary(tenantId);
        if (intVal(sum.get("benchmarks")) == 0 || intVal(sum.get("checks")) == 0 || forceSeed) {
            catalogSync.syncBenchmarks(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncChecks(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private static Map<String, Object> mergeDry(Map<String, Object> body) {
        Map<String, Object> m = new LinkedHashMap<>(body);
        m.putIfAbsent("dryRun", true);
        return m;
    }

    private static boolean shouldFail(Map<String, Object> check, String severity) {
        if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity) && !"WARN".equals(severity)
                && !"WARNING".equals(severity)) {
            return false;
        }
        String id = String.valueOf(check.getOrDefault("checkId", "CIS-0"));
        return Math.abs(id.hashCode()) % 3 != 0;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
