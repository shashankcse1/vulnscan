package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.WazuhNis2EarlyWarningService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 338 — Wazuh → NIS2 Art.23 early-warning cue. */
@RestController
@RequestMapping("/api/v1/compliance/nis2/incidents")
public class WazuhNis2EarlyWarningController {

    private final WazuhNis2EarlyWarningService service;

    public WazuhNis2EarlyWarningController(WazuhNis2EarlyWarningService service) {
        this.service = service;
    }

    @PostMapping("/from-wazuh")
    public Map<String, Object> fromWazuh(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nis2EarlyWarning", service.fromWazuh(body == null ? Map.of("dryRun", true) : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
