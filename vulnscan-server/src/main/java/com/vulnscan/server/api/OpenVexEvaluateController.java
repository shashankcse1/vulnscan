package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.vex.OpenVexEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 341 — OpenVEX evaluate + CRA Art.20 evidence. */
@RestController
public class OpenVexEvaluateController {

    private final OpenVexEvaluateService evaluateService;

    public OpenVexEvaluateController(OpenVexEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/api/v1/integrations/openvex/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evaluateService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/api/v1/compliance/cra/art20/evidence/from-openvex")
    public Map<String, Object> fromOpenVex(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craArt20Evidence", evaluateService.evidenceFromOpenVex(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
