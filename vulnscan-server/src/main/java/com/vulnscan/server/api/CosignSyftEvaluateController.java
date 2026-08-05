package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.CosignSyftEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 319 — Cosign/Syft evaluate + SBOM attest deepen. */
@RestController
public class CosignSyftEvaluateController {

    private final CosignSyftEvaluateService service;

    public CosignSyftEvaluateController(CosignSyftEvaluateService service) {
        this.service = service;
    }

    @PostMapping("/api/v1/integrations/cosign/evaluate")
    public Map<String, Object> cosignEvaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.evaluateCosign(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/api/v1/integrations/syft/evaluate")
    public Map<String, Object> syftEvaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.evaluateSyft(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/api/v1/compliance/cra/sbom-attest")
    public Map<String, Object> sbomAttest(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbomAttest", service.sbomAttest(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
