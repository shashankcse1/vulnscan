package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.sbom.SbomFreshnessOpsService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.UUID;

/**
 * Wave 50 — SBOM freshness ops (inventory, stale list, stale reeval, compare).
 */
@RestController
@RequestMapping("/api/v1")
public class SbomFreshnessController {

    private final SbomFreshnessOpsService freshnessOpsService;

    public SbomFreshnessController(SbomFreshnessOpsService freshnessOpsService) {
        this.freshnessOpsService = freshnessOpsService;
    }

    @GetMapping("/sboms/freshness")
    public Map<String, Object> overview(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return freshnessOpsService.overview(AuthContext.tenantId(), limit);
    }

    @GetMapping("/sboms/stale")
    public Map<String, Object> stale(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return freshnessOpsService.stale(AuthContext.tenantId(), limit);
    }

    @GetMapping("/sboms/{id}/freshness")
    public Map<String, Object> one(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return freshnessOpsService.freshness(id, AuthContext.tenantId());
    }

    @PostMapping("/sboms/reeval-stale")
    public Map<String, Object> reevalStale(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return freshnessOpsService.reevalStale(AuthContext.tenantId(), limit, AuthContext.subject());
    }

    @PostMapping("/sboms/{id}/reeval/compare")
    public Map<String, Object> reevalCompare(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return freshnessOpsService.reevalCompare(id, AuthContext.subject());
    }
}
