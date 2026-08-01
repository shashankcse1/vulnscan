package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.policy.QualityGatePolicyLoader;
import com.vulnscan.engine.portfolio.VulnerabilityAnalysisService;
import com.vulnscan.engine.vex.OpenVexService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Wave 31 — OSS program pack: quality-gate policies + OpenVEX exchange.
 * Wave 59 — OpenVEX export from DT analysis states (?source=analysis).
 */
@RestController
@RequestMapping("/api/v1")
public class OssProgramController {

    private final QualityGatePolicyLoader qualityGatePolicyLoader;
    private final OpenVexService openVexService;
    private final VulnerabilityAnalysisService vulnerabilityAnalysisService;

    public OssProgramController(QualityGatePolicyLoader qualityGatePolicyLoader,
                                OpenVexService openVexService,
                                VulnerabilityAnalysisService vulnerabilityAnalysisService) {
        this.qualityGatePolicyLoader = qualityGatePolicyLoader;
        this.openVexService = openVexService;
        this.vulnerabilityAnalysisService = vulnerabilityAnalysisService;
    }

    @GetMapping("/policies/quality-gates")
    public Map<String, Object> qualityGates() {
        AuthContext.requireAtLeast(Role.VIEWER);
        List<Map<String, Object>> policies = qualityGatePolicyLoader.listBundled();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policies", policies);
        out.put("cue", "SonarQube-style YAML quality gates — use ?policy=release|strict on /scans/{id}/gate");
        return out;
    }

    @GetMapping(value = "/vex", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> exportVex(@RequestParam(required = false) String source) {
        AuthContext.requireAtLeast(Role.VIEWER);
        String src = source == null ? "" : source.trim().toLowerCase(Locale.ROOT);
        String body;
        String filename;
        if ("analysis".equals(src) || "dt".equals(src) || "states".equals(src)) {
            body = vulnerabilityAnalysisService.exportOpenVexFromAnalysis(AuthContext.tenantId());
            filename = "vulnscan.analysis.openvex.json";
        } else {
            body = openVexService.exportOpenVex();
            filename = "vulnscan.openvex.json";
        }
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .contentType(MediaType.APPLICATION_JSON)
                .body(body);
    }

    @PostMapping("/vex/import")
    public Map<String, Object> importVex(@RequestBody String body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return openVexService.importOpenVex(body, AuthContext.subject());
    }
}
