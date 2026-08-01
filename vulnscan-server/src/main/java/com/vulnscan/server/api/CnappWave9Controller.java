package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.CnappQueryLimits;
import com.vulnscan.engine.cnapp.IdentityDepthService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Wave 9 — Identity depth APIs (SoD, standing vs JIT, access-review CSV, trust-path viz).
 */
@RestController
@RequestMapping("/api/v1/cnapp/identity")
public class CnappWave9Controller {

    private final IdentityDepthService identityDepthService;

    public CnappWave9Controller(IdentityDepthService identityDepthService) {
        this.identityDepthService = identityDepthService;
    }

    @GetMapping("/sod-conflicts")
    public Map<String, Object> sodConflicts(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityDepthService.sodConflicts(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/standing-vs-jit")
    public Map<String, Object> standingVsJit(@RequestParam(defaultValue = "40") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityDepthService.standingVsJit(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/access-review")
    public Map<String, Object> accessReview() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityDepthService.accessReviewExport(AuthContext.tenantId());
    }

    @GetMapping(value = "/access-review.csv", produces = "text/csv")
    public ResponseEntity<byte[]> accessReviewCsv() {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> exp = identityDepthService.accessReviewExport(AuthContext.tenantId());
        String csv = String.valueOf(exp.getOrDefault("csv", ""));
        String filename = String.valueOf(exp.getOrDefault("filename", "vulnscan-access-review.csv"));
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .body(csv.getBytes(StandardCharsets.UTF_8));
    }

    @GetMapping("/trust-paths")
    public Map<String, Object> trustPaths(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityDepthService.trustPathViz(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }
}
