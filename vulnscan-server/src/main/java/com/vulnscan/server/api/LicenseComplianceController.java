package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.license.LicenseComplianceOpsService;
import com.vulnscan.engine.license.LicenseGraphService;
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

import java.nio.file.Path;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 51 — license compliance ops; Wave 77 — attribution graph lite.
 */
@RestController
@RequestMapping("/api/v1")
public class LicenseComplianceController {

    private final LicenseComplianceOpsService licenseComplianceOpsService;
    private final LicenseGraphService licenseGraphService;

    public LicenseComplianceController(LicenseComplianceOpsService licenseComplianceOpsService,
                                       LicenseGraphService licenseGraphService) {
        this.licenseComplianceOpsService = licenseComplianceOpsService;
        this.licenseGraphService = licenseGraphService;
    }

    @GetMapping("/licenses/summary")
    public Map<String, Object> summary(@RequestParam(required = false) String root) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Path path = root == null || root.isBlank() ? null : Path.of(root);
        return licenseComplianceOpsService.summary(AuthContext.tenantId(), path);
    }

    @GetMapping("/licenses/violations")
    public Map<String, Object> violations(@RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return licenseComplianceOpsService.violations(AuthContext.tenantId(), limit);
    }

    @PostMapping("/licenses/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return licenseComplianceOpsService.evaluate(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @GetMapping("/licenses/packages")
    public Map<String, Object> packages(@RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return licenseComplianceOpsService.packages(AuthContext.tenantId(), limit);
    }

    @GetMapping("/licenses/export")
    public ResponseEntity<String> export(@RequestParam(defaultValue = "csv") String format,
                                         @RequestParam(defaultValue = "500") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        if (!"csv".equalsIgnoreCase(format)) {
            throw new IllegalArgumentException("format must be csv");
        }
        String csv = licenseComplianceOpsService.exportCsv(AuthContext.tenantId(), limit);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"licenses.csv\"")
                .contentType(new MediaType("text", "csv"))
                .body(csv);
    }

    /** Wave 77 — FOSSA-class attribution graph */
    @GetMapping("/licenses/graph")
    public Map<String, Object> graph(@RequestParam(defaultValue = "200") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return licenseGraphService.graph(AuthContext.tenantId(), limit);
    }

    @GetMapping("/licenses/graph/query")
    public Map<String, Object> graphQuery(@RequestParam(required = false) String license,
                                          @RequestParam(required = false) String packageName,
                                          @RequestParam(required = false) UUID applicationId,
                                          @RequestParam(defaultValue = "2") int depth,
                                          @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return licenseGraphService.query(AuthContext.tenantId(), license, packageName,
                applicationId, depth, limit);
    }

    @GetMapping("/licenses/attribution")
    public Map<String, Object> attribution(@RequestParam(required = false) UUID sbomId,
                                           @RequestParam(required = false) UUID applicationId,
                                           @RequestParam(defaultValue = "200") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return licenseGraphService.attribution(AuthContext.tenantId(), sbomId, applicationId, limit);
    }

    @PostMapping("/licenses/graph/rebuild")
    public Map<String, Object> rebuild() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return licenseGraphService.rebuild(AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/licenses/graph/seed")
    public Map<String, Object> seed(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return licenseGraphService.seed(AuthContext.tenantId(), body == null ? Map.of() : body);
    }

    @GetMapping("/licenses/graph/export")
    public ResponseEntity<String> graphExport(@RequestParam(defaultValue = "csv") String format,
                                              @RequestParam(defaultValue = "500") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        if (!"csv".equalsIgnoreCase(format)) {
            throw new IllegalArgumentException("format must be csv");
        }
        String csv = licenseGraphService.exportCsv(AuthContext.tenantId(), limit);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"license-attribution.csv\"")
                .contentType(new MediaType("text", "csv"))
                .body(csv);
    }
}
