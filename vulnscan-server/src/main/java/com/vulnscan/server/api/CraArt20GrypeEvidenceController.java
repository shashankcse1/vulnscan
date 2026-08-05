package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.GrypeEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 323 — Grype → CRA Art.20 evidence. */
@RestController
@RequestMapping("/api/v1/compliance/cra/art20/evidence")
public class CraArt20GrypeEvidenceController {

    private final GrypeEvaluateService evaluateService;

    public CraArt20GrypeEvidenceController(GrypeEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/from-grype")
    public Map<String, Object> fromGrype(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(evaluateService.evidenceFromGrype(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craArt20Evidence", data);
        return out;
    }
}
