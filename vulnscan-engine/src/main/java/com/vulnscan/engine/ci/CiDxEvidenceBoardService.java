package com.vulnscan.engine.ci;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 418 support — CI/DX evidence board for gate heuristics.
 * Aggregates pipeline plan + annotate + break-glass + outbox cues — not GHAS / not SOAR.
 */
@Service
public class CiDxEvidenceBoardService {

    public static final String CUE =
            "CI/DX evidence board lite — pipeline+annotate+break-glass cues; not GHAS / not SOAR";

    private final CiPipelinePlanService pipelinePlanService;
    private final CiBreakGlassService breakGlassService;
    private final WebhookOutboxService webhookOutboxService;
    private final CiPolicyPackStoreService policyPackStoreService;
    private final AuditService auditService;

    public CiDxEvidenceBoardService(CiPipelinePlanService pipelinePlanService,
                                    CiBreakGlassService breakGlassService,
                                    WebhookOutboxService webhookOutboxService,
                                    CiPolicyPackStoreService policyPackStoreService,
                                    AuditService auditService) {
        this.pipelinePlanService = pipelinePlanService;
        this.breakGlassService = breakGlassService;
        this.webhookOutboxService = webhookOutboxService;
        this.policyPackStoreService = policyPackStoreService;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        Map<String, Object> plan = pipelinePlanService.plan(
                Map.of("dryRun", true, "forge", "github", "failOn", List.of("CI", "DX", "PIPELINE")),
                tenantId, actor);
        Map<String, Object> packs = policyPackStoreService.list(tenantId);
        Map<String, Object> activeBg = breakGlassService.active(tenantId);
        Map<String, Object> outbox = webhookOutboxService.list(Map.of("status", "POISON"), tenantId);

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;

        int steps = plan.get("stepCount") instanceof Number n ? n.intValue() : 0;
        sensors.add(sensor("pipeline-plan", plan.get("wave"), steps < 4 ? 1 : 0, "steps=" + steps));
        if (steps < 4) totalFailed++;

        int packCount = packs.get("count") instanceof Number n ? n.intValue() : 0;
        sensors.add(sensor("policy-packs", packs.get("wave"), packCount < 1 ? 1 : 0, "packs=" + packCount));
        if (packCount < 1) totalFailed++;

        int poison = outbox.get("count") instanceof Number n ? n.intValue() : 0;
        sensors.add(sensor("webhook-outbox", outbox.get("wave"), poison, "poison=" + poison));
        // poison is informational — don't auto-fail board on presence when max is high

        int bgActive = 0;
        if (activeBg.get("active") instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof Map<?, ?> m && "ACTIVE".equalsIgnoreCase(String.valueOf(m.get("status")))) {
                    bgActive++;
                }
            }
        }
        sensors.add(sensor("break-glass", activeBg.get("wave"), bgActive, "active=" + bgActive));

        if (!dryRun) {
            auditService.record("CI_DX_EVIDENCE_BOARD", actor, "CiDxEvidenceBoard", "board",
                    "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("stepCount", steps);
        out.put("sensors", sensors);
        Map<String, Object> pipeline = new LinkedHashMap<>();
        pipeline.put("stepCount", steps);
        pipeline.put("forge", plan.get("forge"));
        pipeline.put("wave", plan.get("wave"));
        out.put("pipeline", pipeline);
        out.put("wave", 418);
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
}
