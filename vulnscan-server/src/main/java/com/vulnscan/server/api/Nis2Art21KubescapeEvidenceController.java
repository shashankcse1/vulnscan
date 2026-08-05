package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.KubescapeEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 294 — Kubescape → NIS2 Art.21 evidence bridge. */
@RestController
@RequestMapping("/api/v1/compliance/nis2/art21/evidence")
public class Nis2Art21KubescapeEvidenceController {

    private final KubescapeEvaluateService evaluateService;

    public Nis2Art21KubescapeEvidenceController(KubescapeEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/from-kubescape")
    public Map<String, Object> fromKubescape(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(evaluateService.evidenceFromKubescape(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nis2Art21Evidence", data);
        return out;
    }
}
