package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.policy.SonarQgSyncService;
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
 * Wave 91 — Sonar Quality Gate catalog + project-status sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/sonar")
public class SonarQgSyncController {

    private final SonarQgSyncService sonarQgSyncService;

    public SonarQgSyncController(SonarQgSyncService sonarQgSyncService) {
        this.sonarQgSyncService = sonarQgSyncService;
    }

    @GetMapping("/quality-gates")
    public Map<String, Object> list(@RequestParam(required = false) String q,
                                    @RequestParam(required = false) Boolean bound,
                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sonarQgSyncService.list(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/quality-gates/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sonarQgSyncService.summary(AuthContext.tenantId());
    }

    @PostMapping("/quality-gates/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return sonarQgSyncService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/quality-gates/{id}/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return sonarQgSyncService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/quality-gates/{id}/evaluate")
    public Map<String, Object> evaluate(@PathVariable("id") UUID id,
                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return sonarQgSyncService.evaluate(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/quality-gates/status/sync")
    public Map<String, Object> syncStatus(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return sonarQgSyncService.syncStatus(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/quality-gates/observations")
    public Map<String, Object> observations(@RequestParam(required = false) UUID applicationId,
                                            @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sonarQgSyncService.observations(AuthContext.tenantId(), applicationId, limit);
    }

    @GetMapping("/quality-gates/export")
    public Map<String, Object> export(@RequestParam(defaultValue = "json") String format,
                                      @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sonarQgSyncService.export(AuthContext.tenantId(), format, limit);
    }
}
