package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 459 — Operator evidence board for gate heuristics.
 * Aggregates OPS|AIRGAP|ISOLATION|METRICS sensors — not SOAR / not Datadog.
 */
@Service
public class OperatorEvidenceBoardService {

    public static final String CUE =
            "Operator evidence board lite — OPS|AIRGAP|ISOLATION|METRICS cues; not SOAR / not Datadog";

    private final ReferenceKitSelfCheckService referenceKitSelfCheckService;
    private final AirGapKitCompletenessService airGapKitCompletenessService;
    private final TenantIsolationProbeService tenantIsolationProbeService;
    private final PrometheusMetricsCatalogService prometheusMetricsCatalogService;
    private final RateLimitAbuseBoardService rateLimitAbuseBoardService;
    private final GoldenPathSlaBoardService goldenPathSlaBoardService;
    private final AuditService auditService;

    public OperatorEvidenceBoardService(ReferenceKitSelfCheckService referenceKitSelfCheckService,
                                        AirGapKitCompletenessService airGapKitCompletenessService,
                                        TenantIsolationProbeService tenantIsolationProbeService,
                                        PrometheusMetricsCatalogService prometheusMetricsCatalogService,
                                        RateLimitAbuseBoardService rateLimitAbuseBoardService,
                                        GoldenPathSlaBoardService goldenPathSlaBoardService,
                                        AuditService auditService) {
        this.referenceKitSelfCheckService = referenceKitSelfCheckService;
        this.airGapKitCompletenessService = airGapKitCompletenessService;
        this.tenantIsolationProbeService = tenantIsolationProbeService;
        this.prometheusMetricsCatalogService = prometheusMetricsCatalogService;
        this.rateLimitAbuseBoardService = rateLimitAbuseBoardService;
        this.goldenPathSlaBoardService = goldenPathSlaBoardService;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        Map<String, Object> ref = referenceKitSelfCheckService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> airgap = airGapKitCompletenessService.score(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> isolation = tenantIsolationProbeService.probe(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> metrics = prometheusMetricsCatalogService.catalog(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> rate = rateLimitAbuseBoardService.board(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> sla = goldenPathSlaBoardService.board(Map.of("dryRun", true), tenantId, actor);

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;

        int refFail = Boolean.TRUE.equals(ref.get("passed")) ? 0 : 1;
        sensors.add(sensor("reference-kit", ref.get("wave"), refFail, "failed=" + ref.get("failedCount")));
        totalFailed += refFail;

        int airFail = Boolean.TRUE.equals(airgap.get("passed")) ? 0 : 1;
        sensors.add(sensor("airgap-kit", airgap.get("wave"), airFail, "overall=" + airgap.get("overallPercent")));
        totalFailed += airFail;

        int isoFail = Boolean.TRUE.equals(isolation.get("passed")) ? 0 : 1;
        sensors.add(sensor("tenant-isolation", isolation.get("wave"), isoFail, "failed=" + isolation.get("failedCount")));
        totalFailed += isoFail;

        int metricCount = intVal(metrics.get("metricCount"));
        int metFail = metricCount < 3 ? 1 : 0;
        sensors.add(sensor("prometheus-catalog", metrics.get("wave"), metFail, "metrics=" + metricCount));
        totalFailed += metFail;

        int rateFail = intVal(rate.get("totalFailed"));
        sensors.add(sensor("rate-limit-board", rate.get("wave"), rateFail, "failed=" + rateFail));
        totalFailed += rateFail;

        // SLA breaches informational — don't fail board by default when budget allows
        sensors.add(sensor("golden-path-sla", sla.get("wave"), 0, "breached=" + sla.get("breachedCount")));

        if (!dryRun) {
            auditService.record("OPERATOR_EVIDENCE_BOARD", actor, "OperatorEvidenceBoard", "board",
                    "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("sensors", sensors);
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("airgapOverall", airgap.get("overallPercent"));
        summary.put("isolationPassed", isolation.get("passed"));
        summary.put("referencePassed", ref.get("passed"));
        out.put("summary", summary);
        out.put("wave", 459);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> sensor(String name, Object wave, int failed, Object mode) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sensor", name);
        m.put("wave", wave);
        m.put("failed", failed);
        m.put("mode", mode);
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
