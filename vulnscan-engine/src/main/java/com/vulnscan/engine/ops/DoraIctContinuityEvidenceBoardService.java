package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.DoraIctContinuityService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Wave 1343 — DORA ICT continuity evidence board (ICTREG|TPP|MAJOR|RESIL). */
@Service
public class DoraIctContinuityEvidenceBoardService {

    public static final String CUE =
            "DORA ICT continuity board lite — ICTREG/TPP/MAJOR/RESIL sensors; not ESMA/ECB / not SOAR";

    private final DoraIctContinuityService continuityService;
    private final AuditService auditService;

    public DoraIctContinuityEvidenceBoardService(DoraIctContinuityService continuityService,
                                                 AuditService auditService) {
        this.continuityService = continuityService;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> empty = Map.of("dryRun", true);
        List<Map<String, Object>> sensors = new ArrayList<>();
        int failed = 0;
        failed += add(sensors, "ict-register", continuityService.ictRiskRegister(empty, tenantId, actor));
        failed += add(sensors, "tlpt-scope", continuityService.tlptScopePlanner(empty, tenantId, actor));
        failed += add(sensors, "tpp-concentration", continuityService.tppConcentrationBoard(empty, tenantId, actor));
        failed += add(sensors, "tpp-exit", continuityService.tppExitChecklist(empty, tenantId, actor));
        failed += add(sensors, "major-incident", continuityService.majorIncidentPack(empty, tenantId, actor));
        failed += add(sensors, "resil-calendar", continuityService.resilienceTestingCalendar(empty, tenantId, actor));
        failed += add(sensors, "tlpt-readiness", continuityService.tlptReadinessScorer(empty, tenantId, actor));
        failed += add(sensors, "info-register", continuityService.informationRegisterExport(empty, tenantId, actor));
        failed += add(sensors, "multi-entity", continuityService.multiEntityRollup(empty, tenantId, actor));
        failed += add(sensors, "bia-templates", continuityService.biaTemplatePack(empty, tenantId, actor));

        if (!dryRun) {
            auditService.record("DORA_ICT_CONTINUITY_BOARD", actor, "DoraIctContinuityBoard",
                    "board", "sensors=" + sensors.size() + " failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", failed);
        out.put("sensors", sensors);
        out.put("passed", failed == 0);
        out.put("wave", 1343);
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
