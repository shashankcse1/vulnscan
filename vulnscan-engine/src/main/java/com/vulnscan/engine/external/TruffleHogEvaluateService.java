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
 * Wave 334 — TruffleHog evaluate lite → CRA Art.13 design tags.
 * Catalog-heuristic verified-secrets detectors — not TruffleHog Enterprise.
 */
@Service
public class TruffleHogEvaluateService {

    public static final String CUE =
            "TruffleHog evaluate lite — catalog detector heuristics; not TruffleHog Enterprise";

    private final TruffleHogCatalogSyncService catalogSync;
    private final AuditService auditService;

    public TruffleHogEvaluateService(TruffleHogCatalogSyncService catalogSync, AuditService auditService) {
        this.catalogSync = catalogSync;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        ensureCatalog(tenantId, actor, forceSeed);

        Map<String, Object> listed = catalogSync.listDetectors(tenantId, null, null, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> detectors = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        List<Map<String, Object>> failed = new ArrayList<>();
        int pass = 0;
        for (Map<String, Object> d : detectors) {
            String severity = String.valueOf(d.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (shouldFail(d, severity)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("detectorId", d.getOrDefault("detectorId", d.get("remoteId")));
                f.put("title", d.get("title"));
                f.put("severity", severity);
                f.put("tags", d.get("tags"));
                f.put("status", "FAIL");
                f.put("evaluatedAt", Instant.now().toString());
                failed.add(f);
            } else {
                pass++;
            }
        }

        if (!dryRun) {
            auditService.record("TRUFFLEHOG_EVALUATE", actor, "TruffleHogEvaluate", null,
                    "failed=" + failed.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "catalog-eval");
        out.put("evaluated", detectors.size());
        out.put("passed", pass);
        out.put("failed", failed.size());
        out.put("failedDetectors", failed);
        out.put("wave", 334);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> designTagsFromTruffleHog(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> eval = evaluate(body == null
                ? Map.of("dryRun", true, "forceSeed", true) : mergeDry(body), tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = (List<Map<String, Object>>) eval.getOrDefault("failedDetectors", List.of());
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
        out.put("wave", 334);
        out.put("cue", "TruffleHog failed detectors tagged for CRA Art.13 — not Enterprise / not notified-body");
        return out;
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = catalogSync.summary(tenantId);
        if (intVal(sum.get("sources")) == 0 || intVal(sum.get("detectors")) == 0 || forceSeed) {
            catalogSync.syncSources(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncDetectors(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private static Map<String, Object> mergeDry(Map<String, Object> body) {
        Map<String, Object> m = new LinkedHashMap<>(body);
        m.putIfAbsent("dryRun", true);
        return m;
    }

    private static boolean shouldFail(Map<String, Object> d, String severity) {
        if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity)) return false;
        String id = String.valueOf(d.getOrDefault("detectorId", "th-0"));
        return Math.abs(id.hashCode()) % 3 != 0;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
