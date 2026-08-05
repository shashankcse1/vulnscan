package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.TrivyEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 322 — Trivy → CRA Art.20 evidence. */
@RestController
@RequestMapping("/api/v1/compliance/cra/art20/evidence")
public class CraArt20TrivyEvidenceController {

    private final TrivyEvaluateService evaluateService;

    public CraArt20TrivyEvidenceController(TrivyEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/from-trivy")
    public Map<String, Object> fromTrivy(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(evaluateService.evidenceFromTrivy(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craArt20Evidence", data);
        return out;
    }
}
