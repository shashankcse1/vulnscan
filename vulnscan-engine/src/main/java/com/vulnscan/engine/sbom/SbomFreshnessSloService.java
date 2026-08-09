package com.vulnscan.engine.sbom;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 359 — SBOM freshness SLO evaluate lite (Dependency-Track deepen).
 * Wraps freshness inventory with SLO targets (freshnessPercent / maxStale) — not DT SaaS alerting.
 */
@Service
public class SbomFreshnessSloService {

    public static final String CUE =
            "SBOM freshness SLO lite — target freshness % / max stale; not Dependency-Track SaaS alerts";

    private final SbomFreshnessOpsService freshnessOps;
    private final AuditService auditService;

    public SbomFreshnessSloService(SbomFreshnessOpsService freshnessOps, AuditService auditService) {
        this.freshnessOps = freshnessOps;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int minFreshnessPercent = intOr(body, "minFreshnessPercent", 80);
        int maxStale = intOr(body, "maxStale", 0);
        int limit = intOr(body, "limit", 100);

        Map<String, Object> overview = freshnessOps.overview(tenantId, limit);
        int count = intVal(overview.get("count"));
        int stale = intVal(overview.get("stale"));
        int fresh = intVal(overview.get("fresh"));
        int freshnessPercent = count == 0 ? 100 : (fresh * 100 / count);

        List<Map<String, Object>> breaches = new ArrayList<>();
        if (count == 0) {
            breaches.add(Map.of("metric", "sbomCount", "value", 0, "threshold", 1,
                    "detail", "no SBOMs — upload CycloneDX/SPDX first"));
        }
        if (freshnessPercent < minFreshnessPercent) {
            breaches.add(Map.of("metric", "freshnessPercent", "value", freshnessPercent,
                    "threshold", minFreshnessPercent));
        }
        if (stale > maxStale) {
            breaches.add(Map.of("metric", "stale", "value", stale, "threshold", maxStale));
        }
        boolean passed = breaches.isEmpty();

        if (!dryRun) {
            auditService.record("SBOM_FRESHNESS_SLO", actor, "SbomFreshnessSlo", "portfolio",
                    "passed=" + passed + " freshnessPercent=" + freshnessPercent, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("passed", passed);
        out.put("sbomCount", count);
        out.put("fresh", fresh);
        out.put("stale", stale);
        out.put("neverReeval", overview.get("neverReeval"));
        out.put("freshnessPercent", freshnessPercent);
        out.put("minFreshnessPercent", minFreshnessPercent);
        out.put("maxStale", maxStale);
        out.put("maxSbomAgeDays", overview.get("maxSbomAgeDays"));
        out.put("breaches", breaches);
        out.put("wave", 359);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art20"));
        return out;
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Integer.parseInt(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (Exception e) {
            return 0;
        }
    }
}
