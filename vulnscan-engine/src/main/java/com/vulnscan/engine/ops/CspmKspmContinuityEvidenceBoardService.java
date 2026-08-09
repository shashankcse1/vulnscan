package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.CspmKspmContinuityService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Wave 1413 — CSPM/KSPM continuity evidence board (SCOUT|STEAM|TOXIC|ADMITR). */
@Service
public class CspmKspmContinuityEvidenceBoardService {

    public static final String CUE =
            "CSPM/KSPM continuity board lite — SCOUT/STEAM/TOXIC/ADMITR sensors; not Wiz / not live admission webhook";

    private final CspmKspmContinuityService continuityService;
    private final AuditService auditService;

    public CspmKspmContinuityEvidenceBoardService(CspmKspmContinuityService continuityService,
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
        failed += add(sensors, "scout", continuityService.scoutSuiteImport(empty, tenantId, actor));
        failed += add(sensors, "steampipe", continuityService.steampipeSqlLibrary(empty, tenantId, actor));
        failed += add(sensors, "openscap", continuityService.openscapBaselineIngest(empty, tenantId, actor));
        failed += add(sensors, "prowler", continuityService.prowlerEvaluatePath(empty, tenantId, actor));
        failed += add(sensors, "kubescape", continuityService.kubescapeClusterMode(empty, tenantId, actor));
        failed += add(sensors, "timeline", continuityService.assetChangeTimeline(empty, tenantId, actor));
        failed += add(sensors, "exposure", continuityService.publicExposureWatcher(empty, tenantId, actor));
        failed += add(sensors, "toxic", continuityService.toxicComboLibrary(empty, tenantId, actor));
        failed += add(sensors, "cis-nist", continuityService.cisNistMappingPack(empty, tenantId, actor));
        failed += add(sensors, "admitr", continuityService.admissionReportOnly(empty, tenantId, actor));
        failed += add(sensors, "nsiso", continuityService.namespaceIsolationBoard(empty, tenantId, actor));

        if (!dryRun) {
            auditService.record("CSPM_KSPM_CONTINUITY_BOARD", actor, "CspmKspmContinuityBoard",
                    "board", "sensors=" + sensors.size() + " failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", failed);
        out.put("sensors", sensors);
        out.put("passed", failed == 0);
        out.put("wave", 1413);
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
