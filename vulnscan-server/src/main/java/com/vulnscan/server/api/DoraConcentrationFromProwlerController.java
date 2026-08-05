package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.ProwlerEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 302 — Prowler → DORA concentration evidence bridge. */
@RestController
@RequestMapping("/api/v1/compliance/dora/roi/concentration")
public class DoraConcentrationFromProwlerController {

    private final ProwlerEvaluateService evaluateService;

    public DoraConcentrationFromProwlerController(ProwlerEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/from-prowler")
    public Map<String, Object> fromProwler(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> data = evaluateService.concentrationEvidenceFromProwler(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("doraConcentrationEvidence", data);
        return out;
    }
}
