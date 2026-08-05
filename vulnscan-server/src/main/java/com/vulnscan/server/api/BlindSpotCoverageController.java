package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.BlindSpotCoverageService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Wave 128 — Executive blind-spot coverage scorecard. */
@RestController
@RequestMapping("/api/v1/cnapp/blind-spot")
public class BlindSpotCoverageController {

    private final BlindSpotCoverageService blindSpot;

    public BlindSpotCoverageController(BlindSpotCoverageService blindSpot) {
        this.blindSpot = blindSpot;
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return blindSpot.summary(AuthContext.tenantId());
    }

    @GetMapping("/drivers")
    public Map<String, Object> drivers() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return blindSpot.drivers(AuthContext.tenantId());
    }

    @GetMapping("/export")
    public Map<String, Object> export() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return blindSpot.exportAuditor(AuthContext.tenantId());
    }
}
