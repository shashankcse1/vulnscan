package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.DataResidencyPolicyService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 487 — Sovereign trust evidence board for gate heuristics.
 * Aggregates RESIDENCY|BOUNDARY|WEBHOOK|ASPM sensors — not Gartner / not notified-body.
 */
@Service
public class SovereignTrustEvidenceBoardService {

    public static final String CUE =
            "Sovereign trust board lite — RESIDENCY|BOUNDARY|WEBHOOK|ASPM cues; not Gartner / not notified-body";

    private final DataResidencyPolicyService residencyPolicyService;
    private final TenantSoftBoundaryAttestService softBoundaryAttestService;
    private final WebhookDeliverySloService webhookDeliverySloService;
    private final ImportParserCoverageService importParserCoverageService;
    private final AspmCorrelationBoardService aspmCorrelationBoardService;
    private final AuditService auditService;

    public SovereignTrustEvidenceBoardService(DataResidencyPolicyService residencyPolicyService,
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

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        Map<String, Object> residency = residencyPolicyService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> boundary = softBoundaryAttestService.attest(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> webhook = webhookDeliverySloService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> parsers = importParserCoverageService.board(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> aspm = aspmCorrelationBoardService.board(Map.of("dryRun", true), tenantId, actor);

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;

        int rFail = Boolean.TRUE.equals(residency.get("passed")) ? 0 : 1;
        sensors.add(sensor("residency", residency.get("wave"), rFail, "failed=" + residency.get("failedCount")));
        totalFailed += rFail;

        int bFail = Boolean.TRUE.equals(boundary.get("passed")) ? 0 : 1;
        sensors.add(sensor("boundary", boundary.get("wave"), bFail, "failed=" + boundary.get("failedCount")));
        totalFailed += bFail;

        int wFail = Boolean.TRUE.equals(webhook.get("passed")) ? 0 : 1;
        sensors.add(sensor("webhook-slo", webhook.get("wave"), wFail, "failed=" + webhook.get("failedCount")));
        totalFailed += wFail;

        int pFail = Boolean.TRUE.equals(parsers.get("passed")) ? 0 : 1;
        sensors.add(sensor("parser-coverage", parsers.get("wave"), pFail, "parsers=" + parsers.get("parserCount")));
        totalFailed += pFail;

        int aFail = Boolean.TRUE.equals(aspm.get("passed")) ? 0 : 1;
        sensors.add(sensor("aspm-correlation", aspm.get("wave"), aFail, "failed=" + aspm.get("failedCount")));
        totalFailed += aFail;

        if (!dryRun) {
            auditService.record("SOVEREIGN_TRUST_BOARD", actor, "SovereignTrustBoard", "board",
                    "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("residencyPassed", residency.get("passed"));
        summary.put("boundaryPassed", boundary.get("passed"));
        summary.put("webhookPassed", webhook.get("passed"));
        summary.put("aspmPassed", Boolean.TRUE.equals(parsers.get("passed"))
                && Boolean.TRUE.equals(aspm.get("passed")));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("sensors", sensors);
        out.put("summary", summary);
        out.put("wave", 487);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> sensor(String id, Object wave, int failed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("wave", wave);
        m.put("failed", failed);
        m.put("detail", detail);
        return m;
    }
}
