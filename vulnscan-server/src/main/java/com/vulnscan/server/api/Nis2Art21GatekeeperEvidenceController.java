package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.GatekeeperEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 324 — Gatekeeper → NIS2 Art.21 evidence. */
@RestController
@RequestMapping("/api/v1/compliance/nis2/art21/evidence")
public class Nis2Art21GatekeeperEvidenceController {

    private final GatekeeperEvaluateService evaluateService;

    public Nis2Art21GatekeeperEvidenceController(GatekeeperEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/from-gatekeeper")
    public Map<String, Object> fromGatekeeper(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(evaluateService.evidenceFromGatekeeper(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nis2Art21Evidence", data);
        return out;
    }
}
