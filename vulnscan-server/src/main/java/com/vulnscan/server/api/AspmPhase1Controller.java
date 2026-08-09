package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.VdrExportService;
import com.vulnscan.engine.finding.FindingBlastRadiusService;
import com.vulnscan.engine.sbom.BomInventoryService;
import com.vulnscan.engine.sbom.ComponentPolicyCelService;
import com.vulnscan.engine.sbom.SbomHashIntegrityService;
import com.vulnscan.engine.vex.CsafVexIoService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/** Waves 350–355 — ASPM Phase 1 SBOM/SCA depth pack. */
@RestController
public class AspmPhase1Controller {

    private final BomInventoryService bomInventoryService;
    private final VdrExportService vdrExportService;
    private final CsafVexIoService csafVexIoService;
    private final SbomHashIntegrityService hashIntegrityService;
    private final ComponentPolicyCelService componentPolicyService;
    private final FindingBlastRadiusService blastRadiusService;

    public AspmPhase1Controller(BomInventoryService bomInventoryService,
                                VdrExportService vdrExportService,
                                CsafVexIoService csafVexIoService,
                                SbomHashIntegrityService hashIntegrityService,
                                ComponentPolicyCelService componentPolicyService,
                                FindingBlastRadiusService blastRadiusService) {
        this.bomInventoryService = bomInventoryService;
        this.vdrExportService = vdrExportService;
        this.csafVexIoService = csafVexIoService;
        this.hashIntegrityService = hashIntegrityService;
        this.componentPolicyService = componentPolicyService;
        this.blastRadiusService = blastRadiusService;
    }

    @PostMapping("/api/v1/sboms/inventory")
    public Map<String, Object> inventory(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("bomInventory", bomInventoryService.inventory(body == null ? Map.of() : body,
                AuthContext.tenantId()));
        return out;
    }

    @GetMapping("/api/v1/sboms/{id}/export/spdx")
    public Map<String, Object> exportSpdx(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("spdxExport", bomInventoryService.exportSpdx(id, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/vdr/export")
    public Map<String, Object> vdrExport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("vdrExport", vdrExportService.export(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/vex/csaf/import")
    public Map<String, Object> csafImport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("csafVexImport", csafVexIoService.importCsafVex(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/vex/csaf/export")
    public Map<String, Object> csafExport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("csafVexExport", csafVexIoService.exportCsafVex(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/vex/csaf/imports/recent")
    public Map<String, Object> csafRecent(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return csafVexIoService.recentImports(limit);
    }

    @PostMapping("/api/v1/sboms/hash-integrity/evaluate")
    public Map<String, Object> hashIntegrity(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbomHashIntegrity", hashIntegrityService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/sboms/component-policy/evaluate")
    public Map<String, Object> componentPolicy(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("componentPolicy", componentPolicyService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/findings/blast-radius")
    public Map<String, Object> blastRadius(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingBlastRadius", blastRadiusService.blast(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
