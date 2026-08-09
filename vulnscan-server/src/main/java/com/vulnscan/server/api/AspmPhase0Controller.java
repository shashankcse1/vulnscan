package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.finding.BranchScopedFindingsService;
import com.vulnscan.engine.importfmt.ImportParserRegistry;
import com.vulnscan.engine.sbom.SbomDeltaAlertService;
import com.vulnscan.engine.service.FindingAutoResolveService;
import com.vulnscan.engine.suppress.AcceptedRiskExpiryService;
import com.vulnscan.engine.vex.OpenVexAuthorService;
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

/** Waves 343–348 — ASPM Phase 0: auto-resolve, risk expiry, branch scope, VEX author, BOM delta, parser SPI. */
@RestController
public class AspmPhase0Controller {

    private final FindingAutoResolveService autoResolveService;
    private final AcceptedRiskExpiryService riskExpiryService;
    private final BranchScopedFindingsService branchScopeService;
    private final OpenVexAuthorService vexAuthorService;
    private final SbomDeltaAlertService deltaAlertService;
    private final ImportParserRegistry parserRegistry;

    public AspmPhase0Controller(FindingAutoResolveService autoResolveService,
                                AcceptedRiskExpiryService riskExpiryService,
                                BranchScopedFindingsService branchScopeService,
                                OpenVexAuthorService vexAuthorService,
                                SbomDeltaAlertService deltaAlertService,
                                ImportParserRegistry parserRegistry) {
        this.autoResolveService = autoResolveService;
        this.riskExpiryService = riskExpiryService;
        this.branchScopeService = branchScopeService;
        this.vexAuthorService = vexAuthorService;
        this.deltaAlertService = deltaAlertService;
        this.parserRegistry = parserRegistry;
    }

    @PostMapping("/api/v1/findings/auto-resolve")
    public Map<String, Object> autoResolve(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("autoResolve", autoResolveService.autoResolve(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/suppressions/expire-and-reopen")
    public Map<String, Object> expireAndReopen(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("acceptedRiskExpiry", riskExpiryService.expireAndReopen(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/findings/by-scope")
    public Map<String, Object> byScope(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return branchScopeService.listByScope(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @PostMapping("/api/v1/scans/{id}/scope")
    public Map<String, Object> tagScope(@PathVariable("id") UUID id,
                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return branchScopeService.tagScan(id, body == null ? Map.of() : body, AuthContext.subject());
    }

    @PostMapping("/api/v1/vex/author")
    public Map<String, Object> authorVex(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("openVexAuthor", vexAuthorService.authorFromFinding(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/sboms/delta-alert/evaluate")
    public Map<String, Object> deltaAlert(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbomDeltaAlert", deltaAlertService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/sboms/delta-alert/recent")
    public Map<String, Object> deltaRecent(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return deltaAlertService.recent(limit);
    }

    @GetMapping("/api/v1/imports/parsers")
    public Map<String, Object> parsers() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return parserRegistry.list();
    }
}
