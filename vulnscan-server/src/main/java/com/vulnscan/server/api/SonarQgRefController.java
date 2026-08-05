package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.policy.SonarQgRefStatusService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;
import java.util.UUID;

/**
 * Wave 94 — Sonar Quality Gate branch/PR ref-status control-plane lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/sonar")
public class SonarQgRefController {

    private final SonarQgRefStatusService refStatusService;

    public SonarQgRefController(SonarQgRefStatusService refStatusService) {
        this.refStatusService = refStatusService;
    }

    @GetMapping("/quality-gates/refs")
    public Map<String, Object> list(@RequestParam(required = false) String refType,
                                    @RequestParam(required = false) String q,
                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return refStatusService.listRefs(AuthContext.tenantId(), refType, q, limit);
    }

    @GetMapping("/quality-gates/refs/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return refStatusService.summary(AuthContext.tenantId());
    }

    @PostMapping("/quality-gates/{id}/refs/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return refStatusService.bindRef(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/quality-gates/refs/status/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return refStatusService.syncRefs(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/quality-gates/{id}/refs/evaluate")
    public Map<String, Object> evaluate(@PathVariable("id") UUID id,
                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return refStatusService.evaluateRef(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/quality-gates/refs/observations")
    public Map<String, Object> observations(@RequestParam(required = false) String refType,
                                            @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return refStatusService.observations(AuthContext.tenantId(), refType, limit);
    }

    @GetMapping("/quality-gates/refs/export")
    public Map<String, Object> export(@RequestParam(defaultValue = "json") String format,
                                      @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return refStatusService.export(AuthContext.tenantId(), format, limit);
    }
}
