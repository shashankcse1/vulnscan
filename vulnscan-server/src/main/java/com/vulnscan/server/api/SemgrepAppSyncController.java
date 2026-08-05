package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.policy.SemgrepAppSyncService;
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
 * Wave 86 — Semgrep App project / policy catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/semgrep")
public class SemgrepAppSyncController {

    private final SemgrepAppSyncService semgrepAppSyncService;

    public SemgrepAppSyncController(SemgrepAppSyncService semgrepAppSyncService) {
        this.semgrepAppSyncService = semgrepAppSyncService;
    }

    @GetMapping("/projects")
    public Map<String, Object> listProjects(@RequestParam(required = false) String q,
                                            @RequestParam(required = false) Boolean bound,
                                            @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return semgrepAppSyncService.listProjects(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/projects/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return semgrepAppSyncService.summary(AuthContext.tenantId());
    }

    @PostMapping("/projects/sync")
    public Map<String, Object> syncProjects(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return semgrepAppSyncService.syncProjects(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/projects/{id}/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return semgrepAppSyncService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/policies")
    public Map<String, Object> listPolicies(@RequestParam(required = false) String q,
                                            @RequestParam(required = false) Boolean pulled,
                                            @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return semgrepAppSyncService.listPolicies(AuthContext.tenantId(), q, pulled, limit);
    }

    @PostMapping("/policies/sync")
    public Map<String, Object> syncPolicies(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return semgrepAppSyncService.syncPolicies(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return semgrepAppSyncService.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }
}
