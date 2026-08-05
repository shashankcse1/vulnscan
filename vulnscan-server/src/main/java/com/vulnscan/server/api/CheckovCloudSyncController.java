package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.policy.CheckovCloudSyncService;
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
 * Wave 101 — Checkov / Bridgecrew policy pack catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/checkov")
public class CheckovCloudSyncController {

    private final CheckovCloudSyncService checkovCloudSyncService;

    public CheckovCloudSyncController(CheckovCloudSyncService checkovCloudSyncService) {
        this.checkovCloudSyncService = checkovCloudSyncService;
    }

    @GetMapping("/packs")
    public Map<String, Object> listPacks(@RequestParam(required = false) String q,
                                         @RequestParam(required = false) Boolean bound,
                                         @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return checkovCloudSyncService.listPacks(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/packs/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return checkovCloudSyncService.summary(AuthContext.tenantId());
    }

    @PostMapping("/packs/sync")
    public Map<String, Object> syncPacks(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return checkovCloudSyncService.syncPacks(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/packs/{id}/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return checkovCloudSyncService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/policies")
    public Map<String, Object> listPolicies(@RequestParam(required = false) String q,
                                            @RequestParam(required = false) UUID packId,
                                            @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return checkovCloudSyncService.listPolicies(AuthContext.tenantId(), q, packId, limit);
    }

    @PostMapping("/policies/sync")
    public Map<String, Object> syncPolicies(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return checkovCloudSyncService.syncPolicies(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return checkovCloudSyncService.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }
}
