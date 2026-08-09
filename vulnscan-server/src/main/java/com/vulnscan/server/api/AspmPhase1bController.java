package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.finding.MultiFeedProvenanceService;
import com.vulnscan.engine.license.LicenseGroupsService;
import com.vulnscan.engine.sbom.SbomExplorerService;
import com.vulnscan.engine.sbom.SbomFreshnessSloService;
import com.vulnscan.engine.sbom.SpdxCycloneDxConvertService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 357–361 — ASPM Phase 1b SBOM/SCA deepen. */
@RestController
public class AspmPhase1bController {

    private final LicenseGroupsService licenseGroupsService;
    private final SpdxCycloneDxConvertService convertService;
    private final SbomFreshnessSloService freshnessSloService;
    private final MultiFeedProvenanceService provenanceService;
    private final SbomExplorerService explorerService;

    public AspmPhase1bController(LicenseGroupsService licenseGroupsService,
                                 SpdxCycloneDxConvertService convertService,
                                 SbomFreshnessSloService freshnessSloService,
                                 MultiFeedProvenanceService provenanceService,
                                 SbomExplorerService explorerService) {
        this.licenseGroupsService = licenseGroupsService;
        this.convertService = convertService;
        this.freshnessSloService = freshnessSloService;
        this.provenanceService = provenanceService;
        this.explorerService = explorerService;
    }

    @GetMapping("/api/v1/licenses/groups")
    public Map<String, Object> licenseGroups() {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("licenseGroups", licenseGroupsService.listGroups(Map.of(), AuthContext.tenantId()));
        return out;
    }

    @PostMapping("/api/v1/licenses/groups/classify")
    public Map<String, Object> classifyLicenses(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("licenseGroupsClassify", licenseGroupsService.classify(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/sboms/convert")
    public Map<String, Object> convert(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbomConvert", convertService.convert(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/sboms/freshness-slo/evaluate")
    public Map<String, Object> freshnessSlo(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbomFreshnessSlo", freshnessSloService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/findings/multi-feed-provenance")
    public Map<String, Object> provenance(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("multiFeedProvenance", provenanceService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/sboms/explore")
    public Map<String, Object> explore(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbomExplorer", explorerService.explore(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
