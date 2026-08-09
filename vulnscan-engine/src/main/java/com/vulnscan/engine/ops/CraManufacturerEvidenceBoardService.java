package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.CraArt13ChecklistService;
import com.vulnscan.engine.compliance.CraCvdIntakeSlaService;
import com.vulnscan.engine.compliance.CraDocLocaleShellService;
import com.vulnscan.engine.compliance.CraSupportPeriodCountdownService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 515 — CRA manufacturer evidence board for gate heuristics.
 * Aggregates ART13|CVD|DOC|SUPPORT sensors — not notified-body / not ENISA.
 */
@Service
public class CraManufacturerEvidenceBoardService {

    public static final String CUE =
            "CRA manufacturer board lite — ART13|CVD|DOCSHELL|SUPPORT cues; not notified-body / not ENISA";

    private final CraArt13ChecklistService art13ChecklistService;
    private final CraCvdIntakeSlaService cvdIntakeSlaService;
    private final CraDocLocaleShellService docLocaleShellService;
    private final CraSupportPeriodCountdownService supportPeriodCountdownService;
    private final AuditService auditService;

    public CraManufacturerEvidenceBoardService(CraArt13ChecklistService art13ChecklistService,
                                               CraCvdIntakeSlaService cvdIntakeSlaService,
                                               CraDocLocaleShellService docLocaleShellService,
                                               CraSupportPeriodCountdownService supportPeriodCountdownService,
                                               AuditService auditService) {
        this.art13ChecklistService = art13ChecklistService;
        this.cvdIntakeSlaService = cvdIntakeSlaService;
        this.docLocaleShellService = docLocaleShellService;
        this.supportPeriodCountdownService = supportPeriodCountdownService;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        Map<String, Object> art13 = art13ChecklistService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> cvd = cvdIntakeSlaService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> doc = docLocaleShellService.generate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> support = supportPeriodCountdownService.board(Map.of("dryRun", true), tenantId, actor);

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;

        int aFail = Boolean.TRUE.equals(art13.get("passed")) ? 0 : 1;
        sensors.add(sensor("art13-checklist", art13.get("wave"), aFail, "failed=" + art13.get("failedCount")));
        totalFailed += aFail;

        int cFail = Boolean.TRUE.equals(cvd.get("passed")) ? 0 : 1;
        sensors.add(sensor("cvd-intake-sla", cvd.get("wave"), cFail, "failed=" + cvd.get("failedCount")));
        totalFailed += cFail;

        int dFail = Boolean.TRUE.equals(doc.get("passed")) ? 0 : 1;
        sensors.add(sensor("doc-locale-shell", doc.get("wave"), dFail, "failed=" + doc.get("failedCount")));
        totalFailed += dFail;

        int sFail = Boolean.TRUE.equals(support.get("passed")) ? 0 : 1;
        sensors.add(sensor("support-countdown", support.get("wave"), sFail, "failed=" + support.get("failedCount")));
        totalFailed += sFail;

        if (!dryRun) {
            auditService.record("CRA_MANUFACTURER_BOARD", actor, "CraManufacturerBoard", "board",
                    "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("art13Passed", art13.get("passed"));
        summary.put("cvdPassed", cvd.get("passed"));
        summary.put("docPassed", doc.get("passed"));
        summary.put("supportPassed", support.get("passed"));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("sensors", sensors);
        out.put("summary", summary);
        out.put("wave", 515);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> sensor(String id, Object wave, int failed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("wave", wave);
        m.put("failed", failed);
        m.put("detail", detail);
        return m;
    }
}
