package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.SupplyChainContinuityService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Wave 1399 — Supply-chain continuity evidence board (GUAC|BLAST|ALLSTAR|ZIZMOR). */
@Service
public class SupplyChainContinuityEvidenceBoardService {

    public static final String CUE =
            "Supply-chain continuity board lite — GUAC/BLAST/ALLSTAR/ZIZMOR sensors; not Neo4j SaaS / not Rekor";

    private final SupplyChainContinuityService continuityService;
    private final AuditService auditService;

    public SupplyChainContinuityEvidenceBoardService(SupplyChainContinuityService continuityService,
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
        failed += add(sensors, "guac", continuityService.guacCollectorAdapter(empty, tenantId, actor));
        failed += add(sensors, "blast", continuityService.blastRadiusQuery(empty, tenantId, actor));
        failed += add(sensors, "slsa", continuityService.slsaLevelTracker(empty, tenantId, actor));
        failed += add(sensors, "intoto", continuityService.intotoAttestationStore(empty, tenantId, actor));
        failed += add(sensors, "cosign", continuityService.cosignKeyringPolicy(empty, tenantId, actor));
        failed += add(sensors, "scorecard", continuityService.scorecardTrend(empty, tenantId, actor));
        failed += add(sensors, "allstar", continuityService.allStarPostureSync(empty, tenantId, actor));
        failed += add(sensors, "zizmor", continuityService.zizmorActionsBridge(empty, tenantId, actor));
        failed += add(sensors, "release-attest", continuityService.releaseAttestationChecklist(empty, tenantId, actor));
        failed += add(sensors, "prov-missing", continuityService.provenanceMissingAlert(empty, tenantId, actor));
        failed += add(sensors, "sigstore-off", continuityService.sigstoreOfflineVerify(empty, tenantId, actor));

        if (!dryRun) {
            auditService.record("SUPPLY_CHAIN_CONTINUITY_BOARD", actor, "SupplyChainContinuityBoard",
                    "board", "sensors=" + sensors.size() + " failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", failed);
        out.put("sensors", sensors);
        out.put("passed", failed == 0);
        out.put("wave", 1399);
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
