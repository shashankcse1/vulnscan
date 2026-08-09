package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.Nis2EntityContinuityService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Wave 1329 — NIS2 entity continuity evidence board (CLASSIF|ART23|CSIRT|XBORDER). */
@Service
public class Nis2EntityContinuityEvidenceBoardService {

    public static final String CUE =
            "NIS2 entity continuity board lite — CLASSIF/ART23/CSIRT/XBORDER sensors; not ENISA / not SOAR";

    private final Nis2EntityContinuityService continuityService;
    private final AuditService auditService;

    public Nis2EntityContinuityEvidenceBoardService(Nis2EntityContinuityService continuityService,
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
        failed += add(sensors, "classifier", continuityService.classifierWizard(empty, tenantId, actor));
        failed += add(sensors, "registry-locale", continuityService.registryLocalePack(empty, tenantId, actor));
        failed += add(sensors, "art21-maturity", continuityService.art21MaturityScorecard(empty, tenantId, actor));
        failed += add(sensors, "art23-sla", continuityService.art23SlaHeatmaps(empty, tenantId, actor));
        failed += add(sensors, "authority-locale", continuityService.authorityLocaleTemplates(empty, tenantId, actor));
        failed += add(sensors, "csirt-directory", continuityService.csirtDirectoryImport(empty, tenantId, actor));
        failed += add(sensors, "supply-binder", continuityService.supplyChainBinder(empty, tenantId, actor));
        failed += add(sensors, "cross-border", continuityService.crossBorderRollup(empty, tenantId, actor));
        failed += add(sensors, "mgmt-attest", continuityService.mgmtAccountabilityAttest(empty, tenantId, actor));

        if (!dryRun) {
            auditService.record("NIS2_ENTITY_CONTINUITY_BOARD", actor, "Nis2EntityContinuityBoard",
                    "board", "sensors=" + sensors.size() + " failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", failed);
        out.put("sensors", sensors);
        out.put("passed", failed == 0);
        out.put("wave", 1329);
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
