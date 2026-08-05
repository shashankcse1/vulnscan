package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.AirGapSovereignOfflinePackService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 305 — sovereign air-gap offline pack. */
@RestController
@RequestMapping("/api/v1/integrations/airgap/sovereign-pack")
public class AirGapSovereignOfflinePackController {

    private final AirGapSovereignOfflinePackService service;

    public AirGapSovereignOfflinePackController(AirGapSovereignOfflinePackService service) {
        this.service = service;
    }

    @GetMapping("/plan")
    public Map<String, Object> plan() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.plan(AuthContext.tenantId()));
    }

    @PostMapping("/build")
    public Map<String, Object> build(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.build(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/verify")
    public Map<String, Object> verify(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.verify(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sovereignPack", data);
        return out;
    }
}
