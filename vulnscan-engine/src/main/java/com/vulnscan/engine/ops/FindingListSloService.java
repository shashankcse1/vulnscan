package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 444 — Finding list SLO evaluate lite.
 * Latency/page-budget cues vs scale suite — not APM SaaS / not Datadog.
 */
@Service
public class FindingListSloService {

    public static final String CUE =
            "Finding list SLO lite — latency/page-budget cues; not APM SaaS / not Datadog";

    private final FindingsScaleSuiteService scaleSuiteService;
    private final FindingKeysetBatchService keysetBatchService;
    private final AuditService auditService;

    public FindingListSloService(FindingsScaleSuiteService scaleSuiteService,
                                 FindingKeysetBatchService keysetBatchService,
                                 AuditService auditService) {
        this.scaleSuiteService = scaleSuiteService;
        this.keysetBatchService = keysetBatchService;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        long p95BudgetMs = 250;
        if (body != null && body.get("p95BudgetMs") != null) {
            try {
                p95BudgetMs = Long.parseLong(String.valueOf(body.get("p95BudgetMs")));
            } catch (Exception ignored) {
            }
        }

        long start = System.nanoTime();
        Map<String, Object> keyset = keysetBatchService.keyset(
                Map.of("limit", body != null && body.get("limit") != null ? body.get("limit") : 50),
                tenantId);
        long elapsedMs = Math.max(1, (System.nanoTime() - start) / 1_000_000L);

        Map<String, Object> suite = scaleSuiteService.summary(tenantId);

        List<Map<String, Object>> checks = new ArrayList<>();
        checks.add(check("p95_budget", elapsedMs <= p95BudgetMs,
                "elapsedMs=" + elapsedMs + " budget=" + p95BudgetMs));
        checks.add(check("page_size", intVal(keyset.get("count")) <= 200,
                "count=" + keyset.get("count")));
        checks.add(check("scale_suite_ready", Boolean.TRUE.equals(suite.get("labReady")),
                "labReady=" + suite.get("labReady")));

        int failed = 0;
        for (Map<String, Object> c : checks) {
            if (!Boolean.TRUE.equals(c.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("FINDING_LIST_SLO", actor, "FindingListSlo", "evaluate",
                    "failed=" + failed + " elapsedMs=" + elapsedMs, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("elapsedMs", elapsedMs);
        out.put("p95BudgetMs", p95BudgetMs);
        out.put("failedChecks", failed);
        out.put("passed", failed == 0);
        out.put("checks", checks);
        out.put("keysetCount", keyset.get("count"));
        out.put("wave", 444);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> check(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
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
