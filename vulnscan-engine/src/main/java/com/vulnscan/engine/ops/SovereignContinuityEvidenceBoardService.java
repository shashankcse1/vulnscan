package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.SovereignContinuityService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Wave 1357 — Sovereign continuity evidence board (LOCALITY|SCHREMS|EGRESS|OFFFEED). */
@Service
public class SovereignContinuityEvidenceBoardService {

    public static final String CUE =
            "Sovereign continuity board lite — LOCALITY/SCHREMS/EGRESS/OFFFEED sensors; not HSM / not eIDAS";

    private final SovereignContinuityService continuityService;
    private final AuditService auditService;

    public SovereignContinuityEvidenceBoardService(SovereignContinuityService continuityService,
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
        failed += add(sensors, "residency-dsl", continuityService.residencyPolicyDsl(empty, tenantId, actor));
        failed += add(sensors, "tia-wizard", continuityService.transferImpactWizard(empty, tenantId, actor));
        failed += add(sensors, "schrems", continuityService.schremsChecklist(empty, tenantId, actor));
        failed += add(sensors, "storage-locality", continuityService.storageLocalityProbe(empty, tenantId, actor));
        failed += add(sensors, "backup-attest", continuityService.backupRegionAttestation(empty, tenantId, actor));
        failed += add(sensors, "airgap-usb", continuityService.airGapUsbManifest(empty, tenantId, actor));
        failed += add(sensors, "offline-cve", continuityService.offlineCveFreshness(empty, tenantId, actor));
        failed += add(sensors, "offline-osv", continuityService.offlineOsvChecksum(empty, tenantId, actor));
        failed += add(sensors, "cmk-rotate", continuityService.cmkRotateCues(empty, tenantId, actor));
        failed += add(sensors, "egress-audit", continuityService.egressAllowlistAuditor(empty, tenantId, actor));
        failed += add(sensors, "kill-switch", continuityService.sovereignKillSwitch(empty, tenantId, actor));

        if (!dryRun) {
            auditService.record("SOVEREIGN_CONTINUITY_BOARD", actor, "SovereignContinuityBoard",
                    "board", "sensors=" + sensors.size() + " failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", failed);
        out.put("sensors", sensors);
        out.put("passed", failed == 0);
        out.put("wave", 1357);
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
