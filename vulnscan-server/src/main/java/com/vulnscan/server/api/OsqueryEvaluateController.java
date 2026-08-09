package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.OsqueryEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 337 — osquery evaluate + NIS2 Art.21 evidence. */
@RestController
public class OsqueryEvaluateController {

    private final OsqueryEvaluateService evaluateService;

    public OsqueryEvaluateController(OsqueryEvaluateService evaluateService) {
        this.evaluateService = evaluateService;
    }

    @PostMapping("/api/v1/integrations/osquery/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evaluateService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/api/v1/compliance/nis2/art21/evidence/from-osquery")
    public Map<String, Object> fromOsquery(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nis2Art21Evidence", evaluateService.evidenceFromOsquery(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
