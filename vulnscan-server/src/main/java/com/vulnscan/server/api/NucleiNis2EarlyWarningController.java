package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.NucleiNis2EarlyWarningService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 333 — Nuclei → NIS2 Art.23 early-warning cue. */
@RestController
@RequestMapping("/api/v1/compliance/nis2/incidents")
public class NucleiNis2EarlyWarningController {

    private final NucleiNis2EarlyWarningService service;

    public NucleiNis2EarlyWarningController(NucleiNis2EarlyWarningService service) {
        this.service = service;
    }

    @PostMapping("/from-nuclei")
    public Map<String, Object> fromNuclei(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nis2EarlyWarning", service.fromNuclei(body == null ? Map.of("dryRun", true) : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
