package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.policy.ZapAfHubSyncService;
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
 * Wave 100 — OWASP ZAP Automation Framework / ZAP Hub plan catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/zap")
public class ZapAfHubSyncController {

    private final ZapAfHubSyncService zapAfHubSyncService;

    public ZapAfHubSyncController(ZapAfHubSyncService zapAfHubSyncService) {
        this.zapAfHubSyncService = zapAfHubSyncService;
    }

    @GetMapping("/plans")
    public Map<String, Object> listPlans(@RequestParam(required = false) String q,
                                         @RequestParam(required = false) Boolean bound,
                                         @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return zapAfHubSyncService.listPlans(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/plans/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return zapAfHubSyncService.summary(AuthContext.tenantId());
    }

    @PostMapping("/plans/sync")
    public Map<String, Object> syncPlans(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return zapAfHubSyncService.syncPlans(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/plans/{id}/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return zapAfHubSyncService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/contexts")
    public Map<String, Object> listContexts(@RequestParam(required = false) String q,
                                            @RequestParam(required = false) UUID planId,
                                            @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return zapAfHubSyncService.listContexts(AuthContext.tenantId(), q, planId, limit);
    }

    @PostMapping("/contexts/sync")
    public Map<String, Object> syncContexts(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return zapAfHubSyncService.syncContexts(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return zapAfHubSyncService.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }
}
