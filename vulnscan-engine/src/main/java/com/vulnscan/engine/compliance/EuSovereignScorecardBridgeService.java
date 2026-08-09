package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.ops.AspmCorrelationBoardService;
import com.vulnscan.engine.ops.ImportParserCoverageService;
import com.vulnscan.engine.ops.TenantSoftBoundaryAttestService;
import com.vulnscan.engine.ops.WebhookDeliverySloService;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 486 — Leadership → sovereign scorecard bridge lite.
 * Bridges leadership cues into residency/boundary/webhook/ASPM narrative — not Gartner.
 */
@Service
public class EuSovereignScorecardBridgeService {

    public static final String CUE =
            "Sovereign scorecard bridge lite — leadership→sovereign narrative; not Gartner MQ";

    private final DataResidencyPolicyService residencyPolicyService;
    private final TenantSoftBoundaryAttestService softBoundaryAttestService;
    private final WebhookDeliverySloService webhookDeliverySloService;
    private final ImportParserCoverageService importParserCoverageService;
    private final AspmCorrelationBoardService aspmCorrelationBoardService;
    private final AuditService auditService;

    public EuSovereignScorecardBridgeService(DataResidencyPolicyService residencyPolicyService,
                                             TenantSoftBoundaryAttestService softBoundaryAttestService,
                                             WebhookDeliverySloService webhookDeliverySloService,
                                             ImportParserCoverageService importParserCoverageService,
                                             AspmCorrelationBoardService aspmCorrelationBoardService,
                                             AuditService auditService) {
        this.residencyPolicyService = residencyPolicyService;
        this.softBoundaryAttestService = softBoundaryAttestService;
        this.webhookDeliverySloService = webhookDeliverySloService;
        this.importParserCoverageService = importParserCoverageService;
        this.aspmCorrelationBoardService = aspmCorrelationBoardService;
        this.auditService = auditService;
    }

    public Map<String, Object> bridge(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        Map<String, Object> residency = residencyPolicyService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> boundary = softBoundaryAttestService.attest(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> webhook = webhookDeliverySloService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> parsers = importParserCoverageService.board(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> aspm = aspmCorrelationBoardService.board(Map.of("dryRun", true), tenantId, actor);

        int score = 0;
        if (Boolean.TRUE.equals(residency.get("passed"))) score += 25;
        if (Boolean.TRUE.equals(boundary.get("passed"))) score += 25;
        if (Boolean.TRUE.equals(webhook.get("passed"))) score += 20;
        if (Boolean.TRUE.equals(parsers.get("passed"))) score += 15;
        if (Boolean.TRUE.equals(aspm.get("passed"))) score += 15;

        if (!dryRun) {
            auditService.record("EU_SOVEREIGN_SCORECARD_BRIDGE", actor, "SovereignBridge", "bridge",
                    "score=" + score, tenantId);
        }

        Map<String, Object> dimensions = new LinkedHashMap<>();
        dimensions.put("residency", residency.get("passed"));
        dimensions.put("boundary", boundary.get("passed"));
        dimensions.put("webhook", webhook.get("passed"));
        dimensions.put("parsers", parsers.get("passed"));
        dimensions.put("aspm", aspm.get("passed"));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("score", score);
        out.put("passed", score >= 70);
        out.put("dimensions", dimensions);
        out.put("wave", 486);
        out.put("cue", CUE);
        return out;
    }
}
