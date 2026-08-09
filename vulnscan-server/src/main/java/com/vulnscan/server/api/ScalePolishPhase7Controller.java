package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.ops.CodeChartaExportService;
import com.vulnscan.engine.ops.FaradayWorkspaceImportDeepenService;
import com.vulnscan.engine.ops.FindingKeysetBatchService;
import com.vulnscan.engine.ops.FindingListSloService;
import com.vulnscan.engine.ops.FindingNotesService;
import com.vulnscan.engine.ops.FindingsExcelExportService;
import com.vulnscan.engine.ops.FindingsScaleSuiteService;
import com.vulnscan.engine.ops.MultiRegionHealthService;
import com.vulnscan.engine.ops.ScalePolishEvidenceBoardService;
import com.vulnscan.engine.ops.SlackTeamsDigestDeepenService;
import com.vulnscan.engine.ops.TenantBackupAutomationService;
import com.vulnscan.engine.ops.TenantRestoreAutomationService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 434–447 — Scale & polish Phase 7 (scale suite/keyset/backup/restore/health/excel/codecharta/digest/notes/faraday/slo/board). */
@RestController
public class ScalePolishPhase7Controller {

    private final FindingsScaleSuiteService scaleSuiteService;
    private final FindingKeysetBatchService keysetBatchService;
    private final TenantBackupAutomationService backupService;
    private final TenantRestoreAutomationService restoreService;
    private final MultiRegionHealthService multiRegionHealthService;
    private final FindingsExcelExportService excelExportService;
    private final CodeChartaExportService codeChartaExportService;
    private final SlackTeamsDigestDeepenService digestDeepenService;
    private final FindingNotesService findingNotesService;
    private final FaradayWorkspaceImportDeepenService faradayDeepenService;
    private final FindingListSloService listSloService;
    private final ScalePolishEvidenceBoardService scalePolishBoardService;

    public ScalePolishPhase7Controller(FindingsScaleSuiteService scaleSuiteService,
                                       FindingKeysetBatchService keysetBatchService,
                                       TenantBackupAutomationService backupService,
                                       TenantRestoreAutomationService restoreService,
                                       MultiRegionHealthService multiRegionHealthService,
                                       FindingsExcelExportService excelExportService,
                                       CodeChartaExportService codeChartaExportService,
                                       SlackTeamsDigestDeepenService digestDeepenService,
                                       FindingNotesService findingNotesService,
                                       FaradayWorkspaceImportDeepenService faradayDeepenService,
                                       FindingListSloService listSloService,
                                       ScalePolishEvidenceBoardService scalePolishBoardService) {
        this.scaleSuiteService = scaleSuiteService;
        this.keysetBatchService = keysetBatchService;
        this.backupService = backupService;
        this.restoreService = restoreService;
        this.multiRegionHealthService = multiRegionHealthService;
        this.excelExportService = excelExportService;
        this.codeChartaExportService = codeChartaExportService;
        this.digestDeepenService = digestDeepenService;
        this.findingNotesService = findingNotesService;
        this.faradayDeepenService = faradayDeepenService;
        this.listSloService = listSloService;
        this.scalePolishBoardService = scalePolishBoardService;
    }

    @PostMapping("/api/v1/scale/findings/suite/plan")
    public Map<String, Object> scalePlan(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingsScaleSuite", scaleSuiteService.plan(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/scale/findings/suite/run")
    public Map<String, Object> scaleRun(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingsScaleSuite", scaleSuiteService.run(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/scale/findings/suite/summary")
    public Map<String, Object> scaleSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return scaleSuiteService.summary(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/findings/keyset")
    public Map<String, Object> keyset(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingKeyset", keysetBatchService.keyset(
                body == null ? Map.of() : body, AuthContext.tenantId()));
        return out;
    }

    @PostMapping("/api/v1/findings/batch/seed")
    public Map<String, Object> batchSeed(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingBatchSeed", keysetBatchService.seed(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/tenants/backup/plan")
    public Map<String, Object> backupPlan(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantBackup", backupService.plan(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/tenants/backup/run")
    public Map<String, Object> backupRun(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantBackup", backupService.run(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/tenants/backup/runs")
    public Map<String, Object> backupRuns() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return backupService.runs(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/tenants/restore/plan")
    public Map<String, Object> restorePlan(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantRestore", restoreService.plan(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/tenants/restore/run")
    public Map<String, Object> restoreRun(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantRestore", restoreService.run(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/multi-region/health/evaluate")
    public Map<String, Object> multiRegionHealth(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("multiRegionHealth", multiRegionHealthService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/ops/multi-region/health/summary")
    public Map<String, Object> multiRegionSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return multiRegionHealthService.summary(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/findings/export.xlsx")
    public Map<String, Object> excelExport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingsExcelExport", excelExportService.export(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/exports/codecharta")
    public Map<String, Object> codeCharta(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("codeChartaExport", codeChartaExportService.export(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/digests/channels/preview")
    public Map<String, Object> digestPreview(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("digestChannel", digestDeepenService.preview(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/digests/channels/run")
    public Map<String, Object> digestRun(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("digestChannel", digestDeepenService.run(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/findings/{id}/notes")
    public Map<String, Object> notesList(@PathVariable("id") String id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return findingNotesService.list(id, AuthContext.tenantId());
    }

    @PostMapping("/api/v1/findings/{id}/notes")
    public Map<String, Object> notesAdd(@PathVariable("id") String id,
                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingNotes", findingNotesService.add(
                id, body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/faraday/workspaces/import-deepen")
    public Map<String, Object> faradayDeepen(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("faradayImportDeepen", faradayDeepenService.deepen(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/scale/findings/list-slo/evaluate")
    public Map<String, Object> listSlo(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingListSlo", listSloService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/scale-polish/board")
    public Map<String, Object> scalePolishBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scalePolishBoard", scalePolishBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
