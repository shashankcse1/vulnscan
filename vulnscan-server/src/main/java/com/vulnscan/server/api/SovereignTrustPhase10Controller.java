package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CraPortalArtifactFreshnessService;
import com.vulnscan.engine.compliance.DataResidencyPolicyService;
import com.vulnscan.engine.compliance.EuEntityResidencyRollupService;
import com.vulnscan.engine.compliance.EuEvaluatorRfpPackService;
import com.vulnscan.engine.compliance.EuSovereignScorecardBridgeService;
import com.vulnscan.engine.compliance.TransferImpactChecklistService;
import com.vulnscan.engine.ops.AspmCorrelationBoardService;
import com.vulnscan.engine.ops.ImportParserCoverageService;
import com.vulnscan.engine.ops.SovereignTrustEvidenceBoardService;
import com.vulnscan.engine.ops.TenantBackupCustodyService;
import com.vulnscan.engine.ops.TenantSoftBoundaryAttestService;
import com.vulnscan.engine.ops.WebhookDeliverySloService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 476–489 — EU Sovereign Trust Phase 10. */
@RestController
public class SovereignTrustPhase10Controller {

    private final DataResidencyPolicyService dataResidencyPolicyService;
    private final TransferImpactChecklistService transferImpactChecklistService;
    private final TenantSoftBoundaryAttestService tenantSoftBoundaryAttestService;
    private final TenantBackupCustodyService tenantBackupCustodyService;
    private final WebhookDeliverySloService webhookDeliverySloService;
    private final ImportParserCoverageService importParserCoverageService;
    private final AspmCorrelationBoardService aspmCorrelationBoardService;
    private final CraPortalArtifactFreshnessService craPortalArtifactFreshnessService;
    private final EuEntityResidencyRollupService euEntityResidencyRollupService;
    private final EuEvaluatorRfpPackService euEvaluatorRfpPackService;
    private final EuSovereignScorecardBridgeService euSovereignScorecardBridgeService;
    private final SovereignTrustEvidenceBoardService sovereignTrustEvidenceBoardService;

    public SovereignTrustPhase10Controller(DataResidencyPolicyService dataResidencyPolicyService,
                                           TransferImpactChecklistService transferImpactChecklistService,
                                           TenantSoftBoundaryAttestService tenantSoftBoundaryAttestService,
                                           TenantBackupCustodyService tenantBackupCustodyService,
                                           WebhookDeliverySloService webhookDeliverySloService,
                                           ImportParserCoverageService importParserCoverageService,
                                           AspmCorrelationBoardService aspmCorrelationBoardService,
                                           CraPortalArtifactFreshnessService craPortalArtifactFreshnessService,
                                           EuEntityResidencyRollupService euEntityResidencyRollupService,
                                           EuEvaluatorRfpPackService euEvaluatorRfpPackService,
                                           EuSovereignScorecardBridgeService euSovereignScorecardBridgeService,
                                           SovereignTrustEvidenceBoardService sovereignTrustEvidenceBoardService) {
        this.dataResidencyPolicyService = dataResidencyPolicyService;
        this.transferImpactChecklistService = transferImpactChecklistService;
        this.tenantSoftBoundaryAttestService = tenantSoftBoundaryAttestService;
        this.tenantBackupCustodyService = tenantBackupCustodyService;
        this.webhookDeliverySloService = webhookDeliverySloService;
        this.importParserCoverageService = importParserCoverageService;
        this.aspmCorrelationBoardService = aspmCorrelationBoardService;
        this.craPortalArtifactFreshnessService = craPortalArtifactFreshnessService;
        this.euEntityResidencyRollupService = euEntityResidencyRollupService;
        this.euEvaluatorRfpPackService = euEvaluatorRfpPackService;
        this.euSovereignScorecardBridgeService = euSovereignScorecardBridgeService;
        this.sovereignTrustEvidenceBoardService = sovereignTrustEvidenceBoardService;
    }

    @PostMapping("/api/v1/compliance/eu/residency/evaluate")
    public Map<String, Object> residency(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dataResidency", dataResidencyPolicyService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/transfer-impact/evaluate")
    public Map<String, Object> transferImpact(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("transferImpact", transferImpactChecklistService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/tenant-boundary/attest")
    public Map<String, Object> tenantBoundary(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantBoundary", tenantSoftBoundaryAttestService.attest(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/tenant-backup/custody")
    public Map<String, Object> tenantBackupCustody(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantBackupCustody", tenantBackupCustodyService.custody(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/webhooks/delivery-slo/evaluate")
    public Map<String, Object> webhookSlo(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("webhookDeliverySlo", webhookDeliverySloService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/imports/parser-coverage")
    public Map<String, Object> parserCoverage(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("importParserCoverage", importParserCoverageService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/aspm/correlation/board")
    public Map<String, Object> aspmCorrelation(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("aspmCorrelation", aspmCorrelationBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/portal/artifact-freshness")
    public Map<String, Object> portalFreshness(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craPortalArtifactFreshness", craPortalArtifactFreshnessService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/entities/residency-rollup")
    public Map<String, Object> residencyRollup(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entityResidencyRollup", euEntityResidencyRollupService.rollup(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/evaluator/rfp-pack")
    public Map<String, Object> rfpPack(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evaluatorRfpPack", euEvaluatorRfpPackService.generate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/sovereign/scorecard-bridge")
    public Map<String, Object> scorecardBridge(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sovereignScorecardBridge", euSovereignScorecardBridgeService.bridge(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/sovereign-trust/board")
    public Map<String, Object> sovereignBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sovereignTrustBoard", sovereignTrustEvidenceBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
