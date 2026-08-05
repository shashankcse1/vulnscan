package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CraPublicTransparencyIndexService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 156 — CRA public DoC + SBOM combined transparency index lite. */
@RestController
@RequestMapping("/api/v1/compliance/cra/public-index")
public class CraPublicTransparencyIndexController {

    private final CraPublicTransparencyIndexService service;

    public CraPublicTransparencyIndexController(CraPublicTransparencyIndexService service) {
        this.service = service;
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

    @PostMapping("/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publicIndex", data);
        return out;
    }
}
