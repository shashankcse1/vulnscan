package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.AirGapCatalogApplianceService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Wave 128 — Air-gap catalog appliance control plane. */
@RestController
@RequestMapping("/api/v1/integrations/airgap")
public class AirGapCatalogApplianceController {

    private final AirGapCatalogApplianceService appliance;

    public AirGapCatalogApplianceController(AirGapCatalogApplianceService appliance) {
        this.appliance = appliance;
    }

    @GetMapping("/manifest")
    public Map<String, Object> manifest() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appliance.manifest(AuthContext.tenantId());
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appliance.summary(AuthContext.tenantId());
    }

    @PostMapping("/bundle/plan")
    public Map<String, Object> planBundle(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return appliance.planBundle(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @PostMapping("/bundle/sync")
    public Map<String, Object> syncBundle(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return appliance.syncBundle(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/bundle/export")
    public Map<String, Object> exportBundle() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appliance.exportManifest(AuthContext.tenantId());
    }

    @PostMapping("/bundle/import")
    public Map<String, Object> importBundle(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return appliance.importManifest(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/runs")
    public Map<String, Object> runs(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appliance.recentRuns(AuthContext.tenantId(), limit);
    }
}
