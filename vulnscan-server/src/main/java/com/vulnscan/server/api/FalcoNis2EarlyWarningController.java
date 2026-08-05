package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.FalcoNis2EarlyWarningService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 297 — Falco → NIS2 Art.23 early-warning cue. */
@RestController
@RequestMapping("/api/v1/compliance/nis2/incidents")
public class FalcoNis2EarlyWarningController {

    private final FalcoNis2EarlyWarningService service;

    public FalcoNis2EarlyWarningController(FalcoNis2EarlyWarningService service) {
        this.service = service;
    }

    @PostMapping("/from-falco")
    public Map<String, Object> fromFalco(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.fromFalco(body == null ? Map.of("dryRun", true) : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nis2EarlyWarning", data);
        return out;
    }
}
