package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.SbomVexContinuityService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Wave 1385 — SBOM/VEX continuity evidence board (BOMINV|VDR|CSAF|CELIC). */
@Service
public class SbomVexContinuityEvidenceBoardService {

    public static final String CUE =
            "SBOM/VEX continuity board lite — BOMINV/VDR/CSAF/CELIC sensors; not Dependency-Track SaaS / not Rekor";

    private final SbomVexContinuityService continuityService;
    private final AuditService auditService;

    public SbomVexContinuityEvidenceBoardService(SbomVexContinuityService continuityService,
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
        failed += add(sensors, "bom-graph", continuityService.bomInventoryGraph(empty, tenantId, actor));
        failed += add(sensors, "cdx-vdr", continuityService.cyclonedxVdrAuthoring(empty, tenantId, actor));
        failed += add(sensors, "csaf-vex", continuityService.csafVexRoundTrip(empty, tenantId, actor));
        failed += add(sensors, "openvex-preview", continuityService.openVexAuthorPreview(empty, tenantId, actor));
        failed += add(sensors, "hash-integrity", continuityService.componentHashIntegrity(empty, tenantId, actor));
        failed += add(sensors, "license-cel", continuityService.licenseCelPack(empty, tenantId, actor));
        failed += add(sensors, "feed-provenance", continuityService.multiFeedProvenance(empty, tenantId, actor));
        failed += add(sensors, "cve-projects", continuityService.affectedProjectsByCve(empty, tenantId, actor));
        failed += add(sensors, "freshness-badge", continuityService.sbomFreshnessBadges(empty, tenantId, actor));
        failed += add(sensors, "sign-checklist", continuityService.sbomSigningChecklist(empty, tenantId, actor));
        failed += add(sensors, "vex-suppress", continuityService.vexNotAffectedSuppress(empty, tenantId, actor));

        if (!dryRun) {
            auditService.record("SBOM_VEX_CONTINUITY_BOARD", actor, "SbomVexContinuityBoard",
                    "board", "sensors=" + sensors.size() + " failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", failed);
        out.put("sensors", sensors);
        out.put("passed", failed == 0);
        out.put("wave", 1385);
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
