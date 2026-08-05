package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CraPublicSbomFreshnessGateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 298 — CRA public SBOM freshness gate. */
@RestController
@RequestMapping("/api/v1/compliance/cra/public-sboms/freshness-gate")
public class CraPublicSbomFreshnessGateController {

    private final CraPublicSbomFreshnessGateService service;

    public CraPublicSbomFreshnessGateController(CraPublicSbomFreshnessGateService service) {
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

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbomFreshnessGate", data);
        return out;
    }
}
