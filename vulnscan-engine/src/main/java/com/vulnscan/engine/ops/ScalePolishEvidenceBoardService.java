package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 445 — Scale/polish evidence board for gate heuristics.
 * Aggregates SCALE|BACKUP|HEALTH|EXPORT sensors — not DR SaaS / not APM.
 */
@Service
public class ScalePolishEvidenceBoardService {

    public static final String CUE =
            "Scale/polish evidence board lite — SCALE|BACKUP|HEALTH|EXPORT cues; not DR SaaS / not APM";

    private final FindingsScaleSuiteService scaleSuiteService;
    private final TenantBackupAutomationService backupService;
    private final TenantRestoreAutomationService restoreService;
    private final MultiRegionHealthService multiRegionHealthService;
    private final FindingsExcelExportService excelExportService;
    private final FindingListSloService listSloService;
    private final AuditService auditService;

    public ScalePolishEvidenceBoardService(FindingsScaleSuiteService scaleSuiteService,
                                           TenantBackupAutomationService backupService,
                                           TenantRestoreAutomationService restoreService,
                                           MultiRegionHealthService multiRegionHealthService,
                                           FindingsExcelExportService excelExportService,
                                           FindingListSloService listSloService,
                                           AuditService auditService) {
        this.scaleSuiteService = scaleSuiteService;
        this.backupService = backupService;
        this.restoreService = restoreService;
        this.multiRegionHealthService = multiRegionHealthService;
        this.excelExportService = excelExportService;
        this.listSloService = listSloService;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        Map<String, Object> suite = scaleSuiteService.plan(
                Map.of("dryRun", true, "targetCount", 1_000_000, "labCap", 10_000), tenantId, actor);
        Map<String, Object> backup = backupService.plan(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> restore = restoreService.plan(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> health = multiRegionHealthService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> excel = excelExportService.export(Map.of("dryRun", true, "limit", 10), tenantId, actor);
        Map<String, Object> slo = listSloService.evaluate(
                Map.of("dryRun", true, "p95BudgetMs", 5000), tenantId, actor);

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;

        int phases = intVal(suite.get("phaseCount"));
        int scaleFail = phases < 3 ? 1 : 0;
        sensors.add(sensor("scale-suite", suite.get("wave"), scaleFail, "phases=" + phases));
        totalFailed += scaleFail;

        int bakSteps = intVal(backup.get("stepCount"));
        int bakFail = bakSteps < 2 ? 1 : 0;
        sensors.add(sensor("backup-plan", backup.get("wave"), bakFail, "steps=" + bakSteps));
        totalFailed += bakFail;

        int restSteps = intVal(restore.get("stepCount"));
        sensors.add(sensor("restore-plan", restore.get("wave"), restSteps < 2 ? 1 : 0, "steps=" + restSteps));
        if (restSteps < 2) totalFailed++;

        int healthFail = Boolean.TRUE.equals(health.get("passed")) ? 0 : 1;
        sensors.add(sensor("multi-region-health", health.get("wave"), healthFail,
                "degraded=" + health.get("degradedOrDown")));
        totalFailed += healthFail;

        int excelFail = intVal(excel.get("rowCount")) < 1 ? 1 : 0;
        sensors.add(sensor("excel-export", excel.get("wave"), excelFail, "rows=" + excel.get("rowCount")));
        totalFailed += excelFail;

        int sloFail = Boolean.TRUE.equals(slo.get("passed")) ? 0 : 1;
        sensors.add(sensor("list-slo", slo.get("wave"), sloFail, "elapsedMs=" + slo.get("elapsedMs")));
        totalFailed += sloFail;

        if (!dryRun) {
            auditService.record("SCALE_POLISH_BOARD", actor, "ScalePolishBoard", "board",
                    "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("sensors", sensors);
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("effectiveCount", suite.get("effectiveCount"));
        summary.put("healthPassed", health.get("passed"));
        summary.put("sloPassed", slo.get("passed"));
        out.put("summary", summary);
        out.put("wave", 445);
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

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (Exception e) {
            return 0;
        }
    }
}
