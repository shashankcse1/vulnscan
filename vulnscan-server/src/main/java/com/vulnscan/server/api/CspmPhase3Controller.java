package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.AttackPathCanvasService;
import com.vulnscan.engine.cspm.AdmissionReportCollectorService;
import com.vulnscan.engine.cspm.AsmExposureWatchService;
import com.vulnscan.engine.cspm.CloudAssetTimelineService;
import com.vulnscan.engine.cspm.CspmControlMapService;
import com.vulnscan.engine.cspm.CspmEvidenceBoardService;
import com.vulnscan.engine.cspm.OpenScapIngestService;
import com.vulnscan.engine.cspm.ScoutSuiteEvaluateService;
import com.vulnscan.engine.cspm.SteampipeQueryService;
import com.vulnscan.engine.cspm.ToxicComboLibraryService;
import com.vulnscan.engine.external.KubescapeEvaluateService;
import com.vulnscan.engine.external.ProwlerEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 378–389 — CSPM Phase 3 (Scout/Steampipe/OpenSCAP/live eval/timeline/watch/toxic/map/admission/board/export). */
@RestController
public class CspmPhase3Controller {

    private final ScoutSuiteEvaluateService scoutSuiteEvaluateService;
    private final SteampipeQueryService steampipeQueryService;
    private final OpenScapIngestService openScapIngestService;
    private final ProwlerEvaluateService prowlerEvaluateService;
    private final KubescapeEvaluateService kubescapeEvaluateService;
    private final CloudAssetTimelineService cloudAssetTimelineService;
    private final AsmExposureWatchService asmExposureWatchService;
    private final ToxicComboLibraryService toxicComboLibraryService;
    private final CspmControlMapService cspmControlMapService;
    private final AdmissionReportCollectorService admissionReportCollectorService;
    private final CspmEvidenceBoardService cspmEvidenceBoardService;
    private final AttackPathCanvasService attackPathCanvasService;

    public CspmPhase3Controller(ScoutSuiteEvaluateService scoutSuiteEvaluateService,
                                SteampipeQueryService steampipeQueryService,
                                OpenScapIngestService openScapIngestService,
                                ProwlerEvaluateService prowlerEvaluateService,
                                KubescapeEvaluateService kubescapeEvaluateService,
                                CloudAssetTimelineService cloudAssetTimelineService,
                                AsmExposureWatchService asmExposureWatchService,
                                ToxicComboLibraryService toxicComboLibraryService,
                                CspmControlMapService cspmControlMapService,
                                AdmissionReportCollectorService admissionReportCollectorService,
                                CspmEvidenceBoardService cspmEvidenceBoardService,
                                AttackPathCanvasService attackPathCanvasService) {
        this.scoutSuiteEvaluateService = scoutSuiteEvaluateService;
        this.steampipeQueryService = steampipeQueryService;
        this.openScapIngestService = openScapIngestService;
        this.prowlerEvaluateService = prowlerEvaluateService;
        this.kubescapeEvaluateService = kubescapeEvaluateService;
        this.cloudAssetTimelineService = cloudAssetTimelineService;
        this.asmExposureWatchService = asmExposureWatchService;
        this.toxicComboLibraryService = toxicComboLibraryService;
        this.cspmControlMapService = cspmControlMapService;
        this.admissionReportCollectorService = admissionReportCollectorService;
        this.cspmEvidenceBoardService = cspmEvidenceBoardService;
        this.attackPathCanvasService = attackPathCanvasService;
    }

    @PostMapping("/api/v1/integrations/scoutsuite/evaluate")
    public Map<String, Object> scoutEval(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scoutSuite", scoutSuiteEvaluateService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/steampipe/sync")
    public Map<String, Object> steampipeSync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("steampipeSync", steampipeQueryService.sync(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/integrations/steampipe/queries")
    public Map<String, Object> steampipeQueries() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return steampipeQueryService.listQueries(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/integrations/steampipe/query")
    public Map<String, Object> steampipeQuery(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("steampipeQuery", steampipeQueryService.query(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/openscap/ingest")
    public Map<String, Object> openscapIngest(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("openScapIngest", openScapIngestService.ingest(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/prowler/evaluate/live")
    public Map<String, Object> prowlerLive(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> req = new LinkedHashMap<>(body == null ? Map.of() : body);
        req.putIfAbsent("mode", "LIVE");
        req.putIfAbsent("dryRun", true);
        req.putIfAbsent("forceSeed", true);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("prowlerLive", prowlerEvaluateService.evaluate(
                req, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/kubescape/evaluate/live")
    public Map<String, Object> kubescapeLive(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> req = new LinkedHashMap<>(body == null ? Map.of() : body);
        req.putIfAbsent("mode", "LIVE");
        req.putIfAbsent("dryRun", true);
        req.putIfAbsent("forceSeed", true);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kubescapeLive", kubescapeEvaluateService.evaluate(
                req, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/assets/timeline")
    public Map<String, Object> assetTimeline(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cloudAssetTimeline", cloudAssetTimelineService.timeline(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/asm/exposure/watch")
    public Map<String, Object> exposureWatch(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("asmExposureWatch", asmExposureWatchService.watch(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/cnapp/asm/exposure/watch/summary")
    public Map<String, Object> exposureWatchSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmExposureWatchService.summary(AuthContext.tenantId());
    }

    @GetMapping("/api/v1/cnapp/toxic-combos")
    public Map<String, Object> toxicList() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return toxicComboLibraryService.list(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/cnapp/toxic-combos")
    public Map<String, Object> toxicUpsert(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("toxicCombo", toxicComboLibraryService.upsert(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/toxic-combos/reload")
    public Map<String, Object> toxicReload(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("toxicComboReload", toxicComboLibraryService.reload(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/toxic-combos/evaluate")
    public Map<String, Object> toxicEval(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("toxicComboEvaluate", toxicComboLibraryService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cspm/control-map/sync")
    public Map<String, Object> controlMapSync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cspmControlMapSync", cspmControlMapService.sync(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cspm/control-map")
    public Map<String, Object> controlMapList(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cspmControlMap", cspmControlMapService.list(
                body == null ? Map.of() : body, AuthContext.tenantId()));
        return out;
    }

    @PostMapping("/api/v1/integrations/admission/report-ingest")
    public Map<String, Object> admissionIngest(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("admissionReportIngest", admissionReportCollectorService.ingest(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/cspm/board")
    public Map<String, Object> cspmBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cspmBoard", cspmEvidenceBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/nis2/art21/evidence/from-cspm-board")
    public Map<String, Object> art21FromBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cspmArt21Evidence", cspmEvidenceBoardService.evidenceFromBoard(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/attack-paths/canvas/export")
    public Map<String, Object> canvasExport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("attackPathExport", attackPathCanvasService.export(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
