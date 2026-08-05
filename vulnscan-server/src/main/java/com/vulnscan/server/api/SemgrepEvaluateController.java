package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.SemgrepEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Wave 316 — Semgrep evaluate lite. */
@RestController
@RequestMapping("/api/v1/integrations/semgrep")
public class SemgrepEvaluateController {

    private final SemgrepEvaluateService evaluateService;

    public SemgrepEvaluateController(SemgrepEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evaluateService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }
}
