package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.policy.QualityGateEvaluator;
import com.vulnscan.engine.policy.QualityGatePolicyLoader;
import com.vulnscan.engine.report.ReportService;
import com.vulnscan.engine.security.SecurityProperties;
import com.vulnscan.engine.service.CoverageService;
import com.vulnscan.engine.service.ReimportMergeService;
import com.vulnscan.engine.service.ScanService;
import com.vulnscan.engine.vex.OpenVexService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
public class ReportController {

    private final ReportService reportService;
    private final CoverageService coverageService;
    private final ScanService scanService;
    private final QualityGateEvaluator qualityGateEvaluator;
    private final QualityGatePolicyLoader qualityGatePolicyLoader;
    private final ReimportMergeService reimportMergeService;
    private final OpenVexService openVexService;
    private final SecurityProperties securityProperties;

    public ReportController(ReportService reportService,
                            CoverageService coverageService,
                            ScanService scanService,
                            QualityGateEvaluator qualityGateEvaluator,
                            QualityGatePolicyLoader qualityGatePolicyLoader,
                            ReimportMergeService reimportMergeService,
                            OpenVexService openVexService,
                            SecurityProperties securityProperties) {
        this.reportService = reportService;
        this.coverageService = coverageService;
        this.scanService = scanService;
        this.qualityGateEvaluator = qualityGateEvaluator;
        this.qualityGatePolicyLoader = qualityGatePolicyLoader;
        this.reimportMergeService = reimportMergeService;
        this.openVexService = openVexService;
        this.securityProperties = securityProperties;
    }

    @GetMapping("/scans/{id}/report")
    public ResponseEntity<String> report(@PathVariable UUID id, @RequestParam(defaultValue = "json") String format) {
        AuthContext.requireAtLeast(Role.VIEWER);
        requireVisibleScan(id);
        String fmt = format.toLowerCase();
        String body;
        if ("openvex".equals(fmt) || "vex".equals(fmt)) {
            body = openVexService.exportForScan(id, scanService.findings(id));
        } else {
            body = reportService.report(id, format);
        }
        MediaType mt = switch (fmt) {
            case "html", "exec" -> MediaType.TEXT_HTML;
            case "csv" -> MediaType.parseMediaType("text/csv");
            case "sarif", "sbom", "cyclonedx", "spdx", "spdx-json", "openvex", "vex", "json" -> MediaType.APPLICATION_JSON;
            default -> MediaType.APPLICATION_JSON;
        };
        String ext = "openvex".equals(fmt) || "vex".equals(fmt) ? "openvex.json" : format;
        return ResponseEntity.ok().contentType(mt).header(HttpHeaders.CONTENT_DISPOSITION,
                "inline; filename=\"scan-" + id + "." + ext + "\"").body(body);
    }

    /** Wave 29 — DefectDojo-style reimport merge against a prior scan. */
    @PostMapping("/scans/{id}/reimport-merge")
    public Map<String, Object> reimportMerge(@PathVariable UUID id, @RequestParam UUID against) {
        AuthContext.requireAtLeast(Role.ANALYST);
        requireVisibleScan(id);
        requireVisibleScan(against);
        return reimportMergeService.merge(id, against, AuthContext.subject());
    }

    @GetMapping("/scans/{id}/coverage")
    public Map<String, Object> coverage(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        requireVisibleScan(id);
        return coverageService.coverage(id);
    }

    @GetMapping("/scans/{id}/diff")
    public Map<String, Object> diff(@PathVariable UUID id, @RequestParam UUID against) {
        AuthContext.requireAtLeast(Role.VIEWER);
        requireVisibleScan(id);
        requireVisibleScan(against);
        return scanService.diff(id, against);
    }

    @PostMapping("/scans/{id}/correlate")
    public Map<String, Object> correlate(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        requireVisibleScan(id);
        return scanService.recorrelate(id);
    }

    @GetMapping("/scans/{id}/attack-paths")
    public Map<String, Object> attackPaths(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        requireVisibleScan(id);
        return scanService.attackPaths(id);
    }

    /**
     * CI/CD quality gate: YAML policy ({@code release}|{@code strict}), optional
     * {@code policyPath} under allowed roots, or legacy {@code blockUnsignedImages}. Wave 31.
     */
    @GetMapping("/scans/{id}/gate")
    public Map<String, Object> qualityGate(@PathVariable UUID id,
                                           @RequestParam(defaultValue = "release") String policy,
                                           @RequestParam(required = false) String policyPath,
                                           @RequestParam(required = false) Boolean blockUnsignedImages) {
        AuthContext.requireAtLeast(Role.VIEWER);
        requireVisibleScan(id);
        var findings = scanService.findings(id);
        QualityGatePolicyLoader.LoadedPolicy loaded;
        if (policyPath != null && !policyPath.isBlank()) {
            Path path = resolveAllowedPolicyPath(policyPath);
            loaded = qualityGatePolicyLoader.loadFromPath(path);
        } else {
            loaded = qualityGatePolicyLoader.loadByName(policy);
        }
        QualityGateEvaluator.GateOptions opts = loaded.options();
        if (blockUnsignedImages != null) {
            opts = new QualityGateEvaluator.GateOptions(
                    opts.failAtOrAbove(), opts.failCategories(), opts.maxCritical(), blockUnsignedImages);
        }
        var result = qualityGateEvaluator.evaluate(findings, opts);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("scanId", id.toString());
        m.put("passed", result.passed());
        m.put("violations", result.violations());
        m.put("findingCount", findings.size());
        m.put("policy", loaded.name());
        m.put("policySource", loaded.source());
        m.put("blockUnsignedImages", opts.blockUnsignedImages());
        m.put("failAtOrAbove", opts.failAtOrAbove().name());
        return m;
    }

    /**
     * Missing scans keep the existing service-level 400. A scan that exists but belongs to
     * another tenant is hidden as 404, matching {@code GET /scans/{id}}.
     */
    private void requireVisibleScan(UUID id) {
        scanService.get(id).ifPresent(job -> {
            if (!scanService.visibleToTenant(job, AuthContext.tenantId())) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Scan not found");
            }
        });
    }

    private Path resolveAllowedPolicyPath(String policyPath) {
        Path path = Path.of(policyPath.trim()).toAbsolutePath().normalize();
        List<String> roots = securityProperties.getAllowedPathRoots();
        if (roots != null && !roots.isEmpty()) {
            String abs = path.toString();
            boolean allowed = roots.stream()
                    .map(r -> Path.of(r).toAbsolutePath().normalize().toString())
                    .anyMatch(abs::startsWith);
            if (!allowed) {
                throw new SecurityException("policyPath is outside allowedPathRoots: " + path);
            }
        }
        return path;
    }
}
