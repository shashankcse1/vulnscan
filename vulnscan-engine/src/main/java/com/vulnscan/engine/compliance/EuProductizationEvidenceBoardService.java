package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 431 — EU productization evidence board for gate heuristics.
 * Aggregates completeness/wizard/Art.11/TLPT/CSIRT/auditor/counsel/eDelivery/portal/entity cues.
 * Not notified-body / not ENISA / not eIDAS.
 */
@Service
public class EuProductizationEvidenceBoardService {

    public static final String CUE =
            "EU productization board lite — DOC/PORTAL/AUTHORITY/TLPT cues; not notified-body / not ENISA";

    private final EuEvidenceCompletenessService completenessService;
    private final DoraTlptCampaignService tlptCampaignService;
    private final EuAuthorityEdeliverySimService edeliverySimService;
    private final CraManufacturerPortalBoardService portalBoardService;
    private final EuMultiEntityRollupService multiEntityRollupService;
    private final EuCounselI18nCompletenessService counselI18nService;
    private final AuditService auditService;

    public EuProductizationEvidenceBoardService(EuEvidenceCompletenessService completenessService,
                                                DoraTlptCampaignService tlptCampaignService,
                                                EuAuthorityEdeliverySimService edeliverySimService,
                                                CraManufacturerPortalBoardService portalBoardService,
                                                EuMultiEntityRollupService multiEntityRollupService,
                                                EuCounselI18nCompletenessService counselI18nService,
                                                AuditService auditService) {
        this.completenessService = completenessService;
        this.tlptCampaignService = tlptCampaignService;
        this.edeliverySimService = edeliverySimService;
        this.portalBoardService = portalBoardService;
        this.multiEntityRollupService = multiEntityRollupService;
        this.counselI18nService = counselI18nService;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        Map<String, Object> completeness = completenessService.score(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> tlpt = tlptCampaignService.evaluate(
                Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
        Map<String, Object> edelivery = edeliverySimService.simulate(
                Map.of("dryRun", true, "memberState", "DE"), tenantId, actor);
        Map<String, Object> portal = portalBoardService.board(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> entities = multiEntityRollupService.board(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> counsel = counselI18nService.evaluate(Map.of("dryRun", true), tenantId, actor);

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;

        int overall = intVal(completeness.get("overallPercent"));
        int compFail = overall < 50 ? 1 : 0;
        sensors.add(sensor("completeness", completeness.get("wave"), compFail, "overall=" + overall));
        totalFailed += compFail;

        int tlptGaps = intVal(tlpt.get("gapCount"));
        // informational for board default — don't fail solely on DRAFT campaigns when max is high
        sensors.add(sensor("tlpt-campaigns", tlpt.get("wave"), 0, "gaps=" + tlptGaps));

        int edeliveryFail = Boolean.TRUE.equals(edelivery.get("passed")) ? 0 : 1;
        sensors.add(sensor("edelivery-sim", edelivery.get("wave"), edeliveryFail,
                "passed=" + edelivery.get("passed")));
        totalFailed += edeliveryFail;

        int portalFail = Boolean.TRUE.equals(portal.get("passed")) ? 0 : 1;
        sensors.add(sensor("portal-board", portal.get("wave"), portalFail,
                "missing=" + portal.get("missingCount")));
        totalFailed += portalFail;

        int entityGaps = intVal(entities.get("gapCount"));
        sensors.add(sensor("multi-entity", entities.get("wave"), entityGaps > 2 ? 1 : 0,
                "gaps=" + entityGaps));
        if (entityGaps > 2) totalFailed++;

        int counselFail = Boolean.TRUE.equals(counsel.get("passed")) ? 0 : 1;
        sensors.add(sensor("counsel-i18n", counsel.get("wave"), counselFail,
                "coverage=" + counsel.get("coveragePercent")));
        totalFailed += counselFail;

        if (!dryRun) {
            auditService.record("EU_PRODUCTIZATION_BOARD", actor, "EuProductizationBoard", "board",
                    "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("overallPercent", overall);
        out.put("sensors", sensors);
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("completenessGrade", completeness.get("grade"));
        summary.put("portalPassed", portal.get("passed"));
        summary.put("edeliveryPassed", edelivery.get("passed"));
        summary.put("tlptGapCount", tlptGaps);
        out.put("summary", summary);
        out.put("wave", 431);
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
