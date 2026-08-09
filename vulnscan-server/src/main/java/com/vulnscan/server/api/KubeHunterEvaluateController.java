package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.KubeHunterEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 336 — kube-hunter evaluate + NIS2 Art.21 evidence. */
@RestController
public class KubeHunterEvaluateController {

    private final KubeHunterEvaluateService evaluateService;

    public KubeHunterEvaluateController(KubeHunterEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/api/v1/integrations/kube-hunter/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evaluateService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/api/v1/compliance/nis2/art21/evidence/from-kube-hunter")
    public Map<String, Object> fromKubeHunter(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nis2Art21Evidence", evaluateService.evidenceFromKubeHunter(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
