package com.vulnscan.engine.enhancement;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 1309 — EVAL_BUYER evidence board aggregating Phase 17 sensors.
 */
@Service
public class EnhancementEvalBuyerEvidenceBoardService {

    public static final String CUE =
            "Enhancement EVAL_BUYER board lite — competitive/diligence/ROI/PoC/GA sensors; not Gartner / not SOAR";

    private final EnhancementEvalBuyerService evalBuyerService;
    private final AuditService auditService;

    public EnhancementEvalBuyerEvidenceBoardService(EnhancementEvalBuyerService evalBuyerService,
                                                    AuditService auditService) {
        this.evalBuyerService = evalBuyerService;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> matrix = evalBuyerService.competitiveMatrix(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> diligence = evalBuyerService.buyerDiligence(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> roi = evalBuyerService.roiCalculator(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> poc = evalBuyerService.pocChecklist(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> ga = evalBuyerService.gaReadiness(Map.of("dryRun", true), tenantId, actor);

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;
        totalFailed += add(sensors, "competitive-matrix", matrix);
        totalFailed += add(sensors, "buyer-diligence", diligence);
        totalFailed += add(sensors, "roi-calculator", roi);
        totalFailed += add(sensors, "poc-checklist", poc);
        totalFailed += add(sensors, "ga-readiness", ga);

        if (!dryRun) {
            auditService.record("ENHANCEMENT_EVAL_BUYER_BOARD", actor, "EnhancementEvalBuyerBoard",
                    "board", "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("sensors", sensors);
        out.put("passed", totalFailed == 0);
        out.put("wave", 1309);
        out.put("cue", CUE);
        return out;
    }

    private static int add(List<Map<String, Object>> sensors, String id, Map<String, Object> src) {
        int fail = Boolean.TRUE.equals(src.get("passed")) ? 0 : 1;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("wave", src.get("wave"));
        m.put("failed", fail);
        m.put("passed", fail == 0);
        sensors.add(m);
        return fail;
    }
}
