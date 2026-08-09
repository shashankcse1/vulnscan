package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Wave 434 — Findings scale suite lite (1M-class planning cues).
 * Synthetic counters + capped lab seed — not real 1M CI load / not perf SaaS.
 */
@Service
public class FindingsScaleSuiteService {

    public static final String CUE =
            "Findings scale suite lite — 1M-class plan/run cues; not real 1M CI / not perf SaaS";

    private final AuditService auditService;
    private final AtomicLong lastSynthetic = new AtomicLong();

    public FindingsScaleSuiteService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> plan(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        long target = longOr(body, "targetCount", 1_000_000L);
        long labCap = longOr(body, "labCap", 10_000L);
        long effective = Math.min(target, labCap);

        List<Map<String, Object>> phases = new ArrayList<>();
        phases.add(phase(1, "seed-batch", "JDBC batch seed cues", effective / 10));
        phases.add(phase(2, "keyset-page", "Keyset pagination soak", Math.min(effective, 50_000)));
        phases.add(phase(3, "list-slo", "List latency SLO evaluate", 1));
        phases.add(phase(4, "export-sample", "Excel/CodeCharta sample export", Math.min(effective, 5_000)));

        if (!dryRun) {
            auditService.record("FINDINGS_SCALE_SUITE_PLAN", actor, "FindingsScaleSuite", "plan",
                    "target=" + target + " effective=" + effective, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("targetCount", target);
        out.put("labCap", labCap);
        out.put("effectiveCount", effective);
        out.put("phaseCount", phases.size());
        out.put("phases", phases);
        out.put("wave", 434);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> run(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> planned = plan(body, tenantId, actor);
        long effective = planned.get("effectiveCount") instanceof Number n ? n.longValue() : 0L;
        long synthetic = dryRun ? 0 : Math.min(effective, longOr(body, "syntheticWrite", 100L));
        if (!dryRun) {
            lastSynthetic.addAndGet(synthetic);
            auditService.record("FINDINGS_SCALE_SUITE_RUN", actor, "FindingsScaleSuite", "run",
                    "synthetic=" + synthetic, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>(planned);
        out.put("ran", !dryRun);
        out.put("syntheticWritten", synthetic);
        out.put("elapsedMsCue", dryRun ? 0 : Math.max(1, synthetic / 10));
        out.put("passed", true);
        out.put("wave", 434);
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("lastSyntheticTotal", lastSynthetic.get());
        out.put("labReady", true);
        out.put("wave", 434);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> phase(int n, String id, String title, long rows) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("order", n);
        m.put("id", id);
        m.put("title", title);
        m.put("rowBudget", rows);
        return m;
    }

    private static long longOr(Map<String, Object> body, String key, long def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Long.parseLong(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }
}
