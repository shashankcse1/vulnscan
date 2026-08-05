package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.EuGoldenPathService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Wave 191/193/194/228 — EU golden path: one ordered journey over the Wave 127–190 EU services.
 * Not a GRC workflow engine / not an ENISA filing SaaS.
 */
@RestController
@RequestMapping("/api/v1/compliance/eu/path")
public class EuGoldenPathController {

    private final EuGoldenPathService service;

    public EuGoldenPathController(EuGoldenPathService service) {
        this.service = service;
    }

    @GetMapping
    public Map<String, Object> root(@RequestParam(defaultValue = "manufacturer") String role) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.status(AuthContext.tenantId(), role));
    }

    @GetMapping("/status")
    public Map<String, Object> status(@RequestParam(defaultValue = "manufacturer") String role) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.status(AuthContext.tenantId(), role));
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.summary(AuthContext.tenantId()));
    }

    @GetMapping("/readiness")
    public Map<String, Object> readiness() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.readiness(AuthContext.tenantId()));
    }

    @PostMapping("/advance")
    public Map<String, Object> advance(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.advance(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/weekly-digest")
    public Map<String, Object> weeklyDigest(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.weeklyDigest(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    /** Wave 256 — isolation + acceptance + share close-out. */
    @PostMapping("/week-ops-close")
    public Map<String, Object> weekOpsClose(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.weekOpsClose(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @GetMapping("/evaluator-brief")
    public Map<String, Object> evaluatorBrief() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.evaluatorBrief(AuthContext.tenantId()));
    }

    /** Wave 202 — anonymized evaluator evidence pack. */
    @PostMapping("/reference-export")
    public Map<String, Object> referenceExport() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.referenceExport(AuthContext.tenantId()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euPath", data);
        return out;
    }
}
