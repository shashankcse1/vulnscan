package com.vulnscan.engine.runtime;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.external.FalcoEvaluateService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 393 — Falco rule CI gate lite.
 * Fails CI when CRITICAL/HIGH Falco evaluate fails exceed threshold — not Falco daemon / not SOAR.
 */
@Service
public class FalcoCiGateService {

    public static final String CUE =
            "Falco CI gate lite — CRITICAL/HIGH fail threshold; not Falco daemon / not SOAR";

    private final FalcoEvaluateService falcoEvaluateService;
    private final AuditService auditService;

    public FalcoCiGateService(FalcoEvaluateService falcoEvaluateService, AuditService auditService) {
        this.falcoEvaluateService = falcoEvaluateService;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int maxCritical = intOr(body, "maxCritical", 0);
        int maxHigh = intOr(body, "maxHigh", 0);

        Map<String, Object> eval = falcoEvaluateService.evaluate(
                Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = eval.get("failedControls") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();

        int critical = 0;
        int high = 0;
        List<Map<String, Object>> blockers = new ArrayList<>();
        for (Map<String, Object> f : failed) {
            String sev = String.valueOf(f.getOrDefault("severity", "")).toUpperCase(Locale.ROOT);
            if ("CRITICAL".equals(sev)) {
                critical++;
                blockers.add(f);
            } else if ("HIGH".equals(sev)) {
                high++;
                blockers.add(f);
            }
        }
        boolean passed = critical <= maxCritical && high <= maxHigh;
        if (!dryRun) {
            auditService.record("FALCO_CI_GATE", actor, "FalcoCiGate", "evaluate",
                    "passed=" + passed + " critical=" + critical + " high=" + high, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("passed", passed);
        out.put("critical", critical);
        out.put("high", high);
        out.put("maxCritical", maxCritical);
        out.put("maxHigh", maxHigh);
        out.put("blockers", blockers.stream().limit(20).toList());
        Map<String, Object> evalSum = new LinkedHashMap<>();
        evalSum.put("failed", eval.get("failed"));
        evalSum.put("wave", eval.get("wave"));
        out.put("evaluate", evalSum);
        out.put("wave", 393);
        out.put("cue", CUE);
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
}
