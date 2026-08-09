package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 473 — Integration health evidence board for gate heuristics.
 * Aggregates CONNECTOR|RETENTION|RBAC|UPGRADE sensors — not ITSM SaaS / not CD SaaS.
 */
@Service
public class IntegrationHealthEvidenceBoardService {

    public static final String CUE =
            "Integration health board lite — CONNECTOR|RETENTION|RBAC|UPGRADE cues; not ITSM / not CD SaaS";

    private final ConnectorHealthBoardService connectorHealthBoardService;
    private final EvidenceRetentionPolicyService evidenceRetentionPolicyService;
    private final RbacMatrixExportService rbacMatrixExportService;
    private final UpgradeReadinessService upgradeReadinessService;
    private final CapabilityMatrixService capabilityMatrixService;
    private final SelfScanCveBoardService selfScanCveBoardService;
    private final AuditService auditService;

    public IntegrationHealthEvidenceBoardService(ConnectorHealthBoardService connectorHealthBoardService,
                                                 EvidenceRetentionPolicyService evidenceRetentionPolicyService,
                                                 RbacMatrixExportService rbacMatrixExportService,
                                                 UpgradeReadinessService upgradeReadinessService,
                                                 CapabilityMatrixService capabilityMatrixService,
                                                 SelfScanCveBoardService selfScanCveBoardService,
                                                 AuditService auditService) {
        this.connectorHealthBoardService = connectorHealthBoardService;
        this.evidenceRetentionPolicyService = evidenceRetentionPolicyService;
        this.rbacMatrixExportService = rbacMatrixExportService;
        this.upgradeReadinessService = upgradeReadinessService;
        this.capabilityMatrixService = capabilityMatrixService;
        this.selfScanCveBoardService = selfScanCveBoardService;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        Map<String, Object> connectors = connectorHealthBoardService.board(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> retention = evidenceRetentionPolicyService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> rbac = rbacMatrixExportService.export(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> upgrade = upgradeReadinessService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> caps = capabilityMatrixService.matrix(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> selfScan = selfScanCveBoardService.board(Map.of("dryRun", true), tenantId, actor);

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;

        int connFail = Boolean.TRUE.equals(connectors.get("passed")) ? 0 : 1;
        sensors.add(sensor("connectors", connectors.get("wave"), connFail, "degraded=" + connectors.get("degradedOrDown")));
        totalFailed += connFail;

        int retFail = Boolean.TRUE.equals(retention.get("passed")) ? 0 : 1;
        sensors.add(sensor("retention", retention.get("wave"), retFail, "policies=" + retention.get("policyCount")));
        totalFailed += retFail;

        int rbacRows = intVal(rbac.get("rowCount"));
        int rbacFail = rbacRows < 3 ? 1 : 0;
        sensors.add(sensor("rbac-matrix", rbac.get("wave"), rbacFail, "rows=" + rbacRows));
        totalFailed += rbacFail;

        int upFail = Boolean.TRUE.equals(upgrade.get("passed")) ? 0 : 1;
        sensors.add(sensor("upgrade-readiness", upgrade.get("wave"), upFail, "failed=" + upgrade.get("failedCount")));
        totalFailed += upFail;

        int enabled = intVal(caps.get("enabledCount"));
        sensors.add(sensor("capability-matrix", caps.get("wave"), enabled < 4 ? 1 : 0, "enabled=" + enabled));
        if (enabled < 4) totalFailed++;

        int cveFail = Boolean.TRUE.equals(selfScan.get("passed")) ? 0 : 1;
        sensors.add(sensor("self-scan-cve", selfScan.get("wave"), cveFail, "critical=" + selfScan.get("criticalCount")));
        totalFailed += cveFail;

        if (!dryRun) {
            auditService.record("INTEGRATION_HEALTH_BOARD", actor, "IntegrationHealthBoard", "board",
                    "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("sensors", sensors);
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("connectorsPassed", connectors.get("passed"));
        summary.put("upgradePassed", upgrade.get("passed"));
        summary.put("enabledCapabilities", enabled);
        out.put("summary", summary);
        out.put("wave", 473);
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
