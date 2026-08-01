package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.orchestrator.RiskWeightService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Wave 53 — configurable RiskScorer weights.
 */
@RestController
@RequestMapping("/api/v1/risk/weights")
public class RiskWeightController {

    private final RiskWeightService riskWeightService;

    public RiskWeightController(RiskWeightService riskWeightService) {
        this.riskWeightService = riskWeightService;
    }

    @GetMapping
    public Map<String, Object> get() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return riskWeightService.get(AuthContext.tenantId());
    }

    @PutMapping
    public Map<String, Object> put(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return riskWeightService.put(AuthContext.tenantId(), body, AuthContext.subject());
    }

    @PostMapping("/reset")
    public Map<String, Object> reset() {
        AuthContext.requireAtLeast(Role.ADMIN);
        return riskWeightService.reset(AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/presets")
    public Map<String, Object> presets() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return riskWeightService.presets();
    }

    @PostMapping("/presets/{id}")
    public Map<String, Object> applyPreset(@PathVariable String id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return riskWeightService.applyPreset(AuthContext.tenantId(), id, AuthContext.subject());
    }

    @PostMapping("/preview")
    public Map<String, Object> preview(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return riskWeightService.preview(AuthContext.tenantId(), body);
    }

    @PostMapping("/rescore")
    public Map<String, Object> rescore(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return riskWeightService.rescoreSample(AuthContext.tenantId(), body);
    }
}
