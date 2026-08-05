package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.TruffleHogEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 334 — TruffleHog evaluate + CRA Art.13 design tags. */
@RestController
public class TruffleHogEvaluateController {

    private final TruffleHogEvaluateService evaluateService;

    public TruffleHogEvaluateController(TruffleHogEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/api/v1/integrations/trufflehog/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evaluateService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/api/v1/compliance/cra/design-tags/from-trufflehog")
    public Map<String, Object> fromTruffleHog(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craDesignTags", evaluateService.designTagsFromTruffleHog(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
