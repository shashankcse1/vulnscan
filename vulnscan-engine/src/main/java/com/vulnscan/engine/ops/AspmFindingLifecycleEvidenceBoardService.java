package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.AspmFindingLifecycleService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Wave 1371 — ASPM finding lifecycle evidence board (TRIAGE|DEDUPE|OWNR|FSLA). */
@Service
public class AspmFindingLifecycleEvidenceBoardService {

    public static final String CUE =
            "ASPM finding lifecycle board lite — TRIAGE/DEDUPE/OWNR/FSLA sensors; not SOAR / not GHAS";

    private final AspmFindingLifecycleService lifecycleService;
    private final AuditService auditService;

    public AspmFindingLifecycleEvidenceBoardService(AspmFindingLifecycleService lifecycleService,
                                                    AuditService auditService) {
        this.lifecycleService = lifecycleService;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> empty = Map.of("dryRun", true);
        List<Map<String, Object>> sensors = new ArrayList<>();
        int failed = 0;
        failed += add(sensors, "parser-spi", lifecycleService.universalParserSpi(empty, tenantId, actor));
        failed += add(sensors, "fingerprint-v2", lifecycleService.fingerprintV2(empty, tenantId, actor));
        failed += add(sensors, "severity-dsl", lifecycleService.severityRuleDsl(empty, tenantId, actor));
        failed += add(sensors, "bulk-accept", lifecycleService.bulkRiskAcceptance(empty, tenantId, actor));
        failed += add(sensors, "dup-merge", lifecycleService.duplicateMerge(empty, tenantId, actor));
        failed += add(sensors, "reimport-idem", lifecycleService.reimportIdempotency(empty, tenantId, actor));
        failed += add(sensors, "active-set", lifecycleService.activeSetSemantics(empty, tenantId, actor));
        failed += add(sensors, "own-inherit", lifecycleService.ownershipInheritance(empty, tenantId, actor));
        failed += add(sensors, "sla-clocks", lifecycleService.findingSlaClocks(empty, tenantId, actor));
        failed += add(sensors, "assign-queue", lifecycleService.assignmentQueues(empty, tenantId, actor));
        failed += add(sensors, "triage-playbooks", lifecycleService.autoTriagePlaybooks(empty, tenantId, actor));

        if (!dryRun) {
            auditService.record("ASPM_FINDING_LIFECYCLE_BOARD", actor, "AspmFindingLifecycleBoard",
                    "board", "sensors=" + sensors.size() + " failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", failed);
        out.put("sensors", sensors);
        out.put("passed", failed == 0);
        out.put("wave", 1371);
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
