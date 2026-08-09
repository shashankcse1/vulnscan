package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 451 — Prometheus metrics catalog lite.
 * Documents /actuator/prometheus metric cues — not Grafana Cloud / not Datadog SaaS.
 */
@Service
public class PrometheusMetricsCatalogService {

    public static final String CUE =
            "Prometheus metrics catalog lite — actuator metric cues; not Grafana Cloud / not Datadog";

    private final AuditService auditService;

    public PrometheusMetricsCatalogService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> catalog(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> metrics = new ArrayList<>();
        metrics.add(metric("vulnscan_findings_open", "gauge", "Open findings"));
        metrics.add(metric("vulnscan_scans_total", "counter", "Scans completed"));
        metrics.add(metric("vulnscan_gate_evaluations_total", "counter", "EU/CI gate evaluations"));
        metrics.add(metric("vulnscan_backup_runs_total", "counter", "Tenant backup runs"));
        metrics.add(metric("vulnscan_http_api_requests", "counter", "API requests (Micrometer)"));
        metrics.add(metric("jvm_memory_used_bytes", "gauge", "JVM heap used"));

        if (!dryRun) {
            auditService.record("PROMETHEUS_METRICS_CATALOG", actor, "PrometheusMetricsCatalog", "catalog",
                    "metrics=" + metrics.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("path", "/actuator/prometheus");
        out.put("metricCount", metrics.size());
        out.put("metrics", metrics);
        out.put("scrapeCue", "scrape_configs: - job_name: vulnscan  metrics_path: /actuator/prometheus");
        out.put("wave", 451);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> metric(String name, String type, String help) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("type", type);
        m.put("help", help);
        return m;
    }
}
