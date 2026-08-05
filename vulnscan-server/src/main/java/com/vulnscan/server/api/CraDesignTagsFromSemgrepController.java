package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.SemgrepEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 316 — Semgrep → CRA Art.13 design tags. */
@RestController
@RequestMapping("/api/v1/compliance/cra/design-tags")
public class CraDesignTagsFromSemgrepController {

    private final SemgrepEvaluateService evaluateService;

    public CraDesignTagsFromSemgrepController(SemgrepEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/from-semgrep")
    public Map<String, Object> fromSemgrep(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(evaluateService.designTagsFromSemgrep(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craDesignTags", data);
        return out;
    }
}
