package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.Nis2EntityMeasuresCoverageService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 292 — NIS2 entity × Art.21 coverage board lite. */
@RestController
@RequestMapping("/api/v1/compliance/nis2/art21/coverage")
public class Nis2EntityMeasuresCoverageController {

    private final Nis2EntityMeasuresCoverageService service;

    public Nis2EntityMeasuresCoverageController(Nis2EntityMeasuresCoverageService service) {
        this.service = service;
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.summary(AuthContext.tenantId()));
    }

    @PostMapping("/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @GetMapping("/export")
    public Map<String, Object> export() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.export(AuthContext.tenantId()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nis2EntityMeasuresCoverage", data);
        return out;
    }
}
