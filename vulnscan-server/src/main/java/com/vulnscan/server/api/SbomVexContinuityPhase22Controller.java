package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.SbomVexContinuityService;
import com.vulnscan.engine.ops.SbomVexContinuityEvidenceBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 1374–1387 — SBOM/VEX Continuity Phase 22. */
@RestController
public class SbomVexContinuityPhase22Controller {

    private final SbomVexContinuityService continuityService;
    private final SbomVexContinuityEvidenceBoardService boardService;

    public SbomVexContinuityPhase22Controller(SbomVexContinuityService continuityService,
                                              SbomVexContinuityEvidenceBoardService boardService) {
        this.continuityService = continuityService;
        this.boardService = boardService;
    }

    @PostMapping("/api/v1/compliance/sbom/inventory/graph")
    public Map<String, Object> bomGraph(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sbomBomInventoryGraph", continuityService.bomInventoryGraph(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sbom/vdr/cyclonedx-author")
    public Map<String, Object> vdr(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("sbomCyclonedxVdrAuthoring", continuityService.cyclonedxVdrAuthoring(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sbom/vex/csaf-roundtrip")
    public Map<String, Object> csaf(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("sbomCsafVexRoundTrip", continuityService.csafVexRoundTrip(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sbom/vex/openvex-preview")
    public Map<String, Object> openVex(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sbomOpenVexAuthorPreview", continuityService.openVexAuthorPreview(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sbom/component/hash-integrity")
    public Map<String, Object> hash(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sbomComponentHashIntegrity", continuityService.componentHashIntegrity(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sbom/license/cel-pack")
    public Map<String, Object> cel(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("sbomLicenseCelPack", continuityService.licenseCelPack(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sbom/feed/multi-provenance")
    public Map<String, Object> provenance(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sbomMultiFeedProvenance", continuityService.multiFeedProvenance(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sbom/cve/affected-projects")
    public Map<String, Object> cveProjects(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sbomAffectedProjectsByCve", continuityService.affectedProjectsByCve(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sbom/freshness/portal-badges")
    public Map<String, Object> freshness(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sbomFreshnessBadges", continuityService.sbomFreshnessBadges(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sbom/signing/checklist")
    public Map<String, Object> signing(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("sbomSigningChecklist", continuityService.sbomSigningChecklist(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sbom/vex/not-affected-suppress")
    public Map<String, Object> suppress(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("sbomVexNotAffectedSuppress", continuityService.vexNotAffectedSuppress(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/ops/sbom-vex/board")
    public Map<String, Object> board(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sbomVexContinuityBoard", boardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(String key, Map<String, Object> value) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(key, value);
        return out;
    }
}
