package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.KicsEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Wave 295 — KICS evaluate lite. */
@RestController
@RequestMapping("/api/v1/integrations/kics")
public class KicsEvaluateController {

    private final KicsEvaluateService evaluateService;

    public KicsEvaluateController(KicsEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evaluateService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }
}
