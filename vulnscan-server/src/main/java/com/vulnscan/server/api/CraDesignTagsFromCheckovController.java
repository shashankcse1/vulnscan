package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.CheckovEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 315 — Checkov → CRA Art.13 design tags. */
@RestController
@RequestMapping("/api/v1/compliance/cra/design-tags")
public class CraDesignTagsFromCheckovController {

    private final CheckovEvaluateService evaluateService;

    public CraDesignTagsFromCheckovController(CheckovEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/from-checkov")
    public Map<String, Object> fromCheckov(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(evaluateService.designTagsFromCheckov(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craDesignTags", data);
        return out;
    }
}
