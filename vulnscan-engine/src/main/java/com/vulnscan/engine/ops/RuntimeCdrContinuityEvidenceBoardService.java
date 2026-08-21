package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.RuntimeCdrContinuityService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Wave 1427 — Runtime/CDR continuity evidence board (WAZUH|OSQUERY|ATTCK|DRIFT). */
@Service
public class RuntimeCdrContinuityEvidenceBoardService {

    public static final String CUE =
            "Runtime/CDR continuity board lite — WAZUH/OSQUERY/ATTCK/DRIFT sensors; not Falco daemon / not SOAR";

    private final RuntimeCdrContinuityService continuityService;
    private final AuditService auditService;

    public RuntimeCdrContinuityEvidenceBoardService(RuntimeCdrContinuityService continuityService,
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
        failed += add(sensors, "wazuh", continuityService.wazuhArt21Bridge(empty, tenantId, actor));
        failed += add(sensors, "falco-ci", continuityService.falcoRuleCiGate(empty, tenantId, actor));
        failed += add(sensors, "osquery", continuityService.osqueryJobQueue(empty, tenantId, actor));
        failed += add(sensors, "finding-join", continuityService.runtimeFindingJoin(empty, tenantId, actor));
        failed += add(sensors, "killchain", continuityService.processImageCveKillChain(empty, tenantId, actor));
        failed += add(sensors, "ebpf", continuityService.ebpfSensorContract(empty, tenantId, actor));
        failed += add(sensors, "drift", continuityService.containerDriftSbom(empty, tenantId, actor));
        failed += add(sensors, "stix", continuityService.stixTaxiiExport(empty, tenantId, actor));
        failed += add(sensors, "attck", continuityService.mitreAttackHeatmap(empty, tenantId, actor));
        failed += add(sensors, "timeline", continuityService.incidentTimelineBuilder(empty, tenantId, actor));
        failed += add(sensors, "cdr-playbooks", continuityService.cdrPlaybookTemplates(empty, tenantId, actor));

        if (!dryRun) {
            auditService.record("RUNTIME_CDR_CONTINUITY_BOARD", actor, "RuntimeCdrContinuityBoard",
                    "board", "sensors=" + sensors.size() + " failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", failed);
        out.put("sensors", sensors);
        out.put("passed", failed == 0);
        out.put("wave", 1427);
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
