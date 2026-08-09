package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CspmKspmContinuityService;
import com.vulnscan.engine.ops.CspmKspmContinuityEvidenceBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 1402–1415 — CSPM/KSPM Continuity Phase 24. */
@RestController
public class CspmKspmContinuityPhase24Controller {

    private final CspmKspmContinuityService continuityService;
    private final CspmKspmContinuityEvidenceBoardService boardService;

    public CspmKspmContinuityPhase24Controller(CspmKspmContinuityService continuityService,
                                               CspmKspmContinuityEvidenceBoardService boardService) {
        this.continuityService = continuityService;
        this.boardService = boardService;
    }

    @PostMapping("/api/v1/compliance/cspm/scout/import")
    public Map<String, Object> scout(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("cspmScoutSuiteImport", continuityService.scoutSuiteImport(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/cspm/steampipe/sql-library")
    public Map<String, Object> steampipe(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("cspmSteampipeSqlLibrary", continuityService.steampipeSqlLibrary(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/cspm/openscap/baseline-ingest")
    public Map<String, Object> openscap(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("cspmOpenscapBaselineIngest", continuityService.openscapBaselineIngest(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/cspm/prowler/evaluate-path")
    public Map<String, Object> prowler(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("cspmProwlerEvaluatePath", continuityService.prowlerEvaluatePath(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/kspm/kubescape/cluster-mode")
    public Map<String, Object> kubescape(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("kspmKubescapeClusterMode", continuityService.kubescapeClusterMode(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/cspm/asset/change-timeline")
    public Map<String, Object> timeline(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("cspmAssetChangeTimeline", continuityService.assetChangeTimeline(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/cspm/exposure/public-watcher")
    public Map<String, Object> exposure(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("cspmPublicExposureWatcher", continuityService.publicExposureWatcher(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/cspm/toxic-combo/library")
    public Map<String, Object> toxic(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("cspmToxicComboLibrary", continuityService.toxicComboLibrary(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/cspm/mapping/cis-nist")
    public Map<String, Object> mapping(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("cspmCisNistMappingPack", continuityService.cisNistMappingPack(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/kspm/admission/report-only")
    public Map<String, Object> admission(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("kspmAdmissionReportOnly", continuityService.admissionReportOnly(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/kspm/namespace/isolation-board")
    public Map<String, Object> nsiso(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("kspmNamespaceIsolationBoard", continuityService.namespaceIsolationBoard(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/ops/cspm-kspm/board")
    public Map<String, Object> board(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("cspmKspmContinuityBoard", boardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(String key, Map<String, Object> value) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(key, value);
        return out;
    }
}
