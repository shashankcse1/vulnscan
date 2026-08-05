package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.TerrascanTfsecEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 329–330 — Terrascan / tfsec evaluate + CRA Art.13 design tags. */
@RestController
public class TerrascanTfsecEvaluateController {

    private final TerrascanTfsecEvaluateService evaluateService;

    public TerrascanTfsecEvaluateController(TerrascanTfsecEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/api/v1/integrations/terrascan/evaluate")
    public Map<String, Object> evaluateTerrascan(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evaluateService.evaluateTerrascan(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/api/v1/compliance/cra/design-tags/from-terrascan")
    public Map<String, Object> fromTerrascan(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craDesignTags", evaluateService.designTagsFromTerrascan(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/tfsec/evaluate")
    public Map<String, Object> evaluateTfsec(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evaluateService.evaluateTfsec(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/api/v1/compliance/cra/design-tags/from-tfsec")
    public Map<String, Object> fromTfsec(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craDesignTags", evaluateService.designTagsFromTfsec(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
