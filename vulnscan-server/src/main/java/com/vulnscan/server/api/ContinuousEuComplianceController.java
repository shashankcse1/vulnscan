package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.ContinuousEuComplianceService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 140 — continuous EU compliance detect lite API. */
@RestController
@RequestMapping("/api/v1/compliance/eu/continuous")
public class ContinuousEuComplianceController {

    private final ContinuousEuComplianceService service;

    public ContinuousEuComplianceController(ContinuousEuComplianceService service) {
        this.service = service;
    }

    @GetMapping("/status")
    public Map<String, Object> status() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.status());
    }

    @PostMapping("/run")
    public Map<String, Object> run(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        return wrap(service.run(dryRun, AuthContext.tenantId(), AuthContext.subject()));
    }

    @GetMapping("/runs")
    public Map<String, Object> runs(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listRuns(AuthContext.tenantId(), limit));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euContinuous", data);
        return out;
    }
}
