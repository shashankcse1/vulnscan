package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.KubeBenchEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 317 — kube-bench → NIS2 Art.21 evidence bridge. */
@RestController
@RequestMapping("/api/v1/compliance/nis2/art21/evidence")
public class Nis2Art21KubeBenchEvidenceController {

    private final KubeBenchEvaluateService evaluateService;

    public Nis2Art21KubeBenchEvidenceController(KubeBenchEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/from-kube-bench")
    public Map<String, Object> fromKubeBench(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(evaluateService.evidenceFromKubeBench(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nis2Art21Evidence", data);
        return out;
    }
}
