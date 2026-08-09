package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.ops.CapabilityMatrixService;
import com.vulnscan.engine.ops.ConfigDriftService;
import com.vulnscan.engine.ops.ConnectorHealthBoardService;
import com.vulnscan.engine.ops.ControlPlaneSecretsRotationService;
import com.vulnscan.engine.ops.DrRunbookService;
import com.vulnscan.engine.ops.EvidenceRetentionPolicyService;
import com.vulnscan.engine.ops.IntegrationHealthEvidenceBoardService;
import com.vulnscan.engine.ops.RbacMatrixExportService;
import com.vulnscan.engine.ops.SelfScanCveBoardService;
import com.vulnscan.engine.ops.ShippedOssLicenseBoardService;
import com.vulnscan.engine.ops.SupportBundleService;
import com.vulnscan.engine.ops.UpgradeReadinessService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 462–475 — Integration health Phase 9 (connectors/retention/capabilities/DR/secrets/RBAC/config/self-scan/license/support/upgrade/board). */
@RestController
public class IntegrationHealthPhase9Controller {

    private final ConnectorHealthBoardService connectorHealthBoardService;
    private final EvidenceRetentionPolicyService evidenceRetentionPolicyService;
    private final CapabilityMatrixService capabilityMatrixService;
    private final DrRunbookService drRunbookService;
    private final ControlPlaneSecretsRotationService secretsRotationService;
    private final RbacMatrixExportService rbacMatrixExportService;
    private final ConfigDriftService configDriftService;
    private final SelfScanCveBoardService selfScanCveBoardService;
    private final ShippedOssLicenseBoardService shippedOssLicenseBoardService;
    private final SupportBundleService supportBundleService;
    private final UpgradeReadinessService upgradeReadinessService;
    private final IntegrationHealthEvidenceBoardService integrationHealthBoardService;

    public IntegrationHealthPhase9Controller(ConnectorHealthBoardService connectorHealthBoardService,
                                             EvidenceRetentionPolicyService evidenceRetentionPolicyService,
                                             CapabilityMatrixService capabilityMatrixService,
                                             DrRunbookService drRunbookService,
                                             ControlPlaneSecretsRotationService secretsRotationService,
                                             RbacMatrixExportService rbacMatrixExportService,
                                             ConfigDriftService configDriftService,
                                             SelfScanCveBoardService selfScanCveBoardService,
                                             ShippedOssLicenseBoardService shippedOssLicenseBoardService,
                                             SupportBundleService supportBundleService,
                                             UpgradeReadinessService upgradeReadinessService,
                                             IntegrationHealthEvidenceBoardService integrationHealthBoardService) {
        this.connectorHealthBoardService = connectorHealthBoardService;
        this.evidenceRetentionPolicyService = evidenceRetentionPolicyService;
        this.capabilityMatrixService = capabilityMatrixService;
        this.drRunbookService = drRunbookService;
        this.secretsRotationService = secretsRotationService;
        this.rbacMatrixExportService = rbacMatrixExportService;
        this.configDriftService = configDriftService;
        this.selfScanCveBoardService = selfScanCveBoardService;
        this.shippedOssLicenseBoardService = shippedOssLicenseBoardService;
        this.supportBundleService = supportBundleService;
        this.upgradeReadinessService = upgradeReadinessService;
        this.integrationHealthBoardService = integrationHealthBoardService;
    }

    @PostMapping("/api/v1/ops/connectors/health")
    public Map<String, Object> connectors(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("connectorHealth", connectorHealthBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/evidence-retention/evaluate")
    public Map<String, Object> retention(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evidenceRetention", evidenceRetentionPolicyService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/capabilities/matrix")
    public Map<String, Object> capabilities(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("capabilityMatrix", capabilityMatrixService.matrix(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/dr/runbook")
    public Map<String, Object> drRunbook(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("drRunbook", drRunbookService.plan(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/secrets/rotation/checklist")
    public Map<String, Object> secretsRotation(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("secretsRotation", secretsRotationService.checklist(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/rbac/matrix/export")
    public Map<String, Object> rbacExport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rbacMatrix", rbacMatrixExportService.export(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/config/drift")
    public Map<String, Object> configDrift(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("configDrift", configDriftService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/self-scan/cve/board")
    public Map<String, Object> selfScan(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("selfScanCveBoard", selfScanCveBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/shipped-oss/licenses")
    public Map<String, Object> shippedLicenses(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("shippedOssLicenses", shippedOssLicenseBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/support-bundle/generate")
    public Map<String, Object> supportBundle(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("supportBundle", supportBundleService.generate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/upgrade/readiness")
    public Map<String, Object> upgradeReadiness(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("upgradeReadiness", upgradeReadinessService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/integration-health/board")
    public Map<String, Object> integrationBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("integrationHealthBoard", integrationHealthBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
