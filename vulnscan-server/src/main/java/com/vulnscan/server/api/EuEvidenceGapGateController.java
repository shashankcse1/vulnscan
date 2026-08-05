package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.EuEvidenceGapGateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 306 — CRA/NIS2 evidence gap CI gate. */
@RestController
@RequestMapping("/api/v1/compliance/eu/evidence-gap-gate")
public class EuEvidenceGapGateController {

    private final EuEvidenceGapGateService service;

    public EuEvidenceGapGateController(EuEvidenceGapGateService service) {
        this.service = service;
    }

    @PostMapping("/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> data = service.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euEvidenceGate", data);
        return out;
    }
}
