package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.policy.NucleiCloudSyncService;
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
 * Wave 99 — Nuclei / ProjectDiscovery Cloud templateset sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/nuclei")
public class NucleiCloudSyncController {

    private final NucleiCloudSyncService nucleiCloudSyncService;

    public NucleiCloudSyncController(NucleiCloudSyncService nucleiCloudSyncService) {
        this.nucleiCloudSyncService = nucleiCloudSyncService;
    }

    @GetMapping("/templatesets")
    public Map<String, Object> listTemplatesets(@RequestParam(required = false) String q,
                                                @RequestParam(required = false) Boolean bound,
                                                @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return nucleiCloudSyncService.listTemplatesets(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/templatesets/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return nucleiCloudSyncService.summary(AuthContext.tenantId());
    }

    @PostMapping("/templatesets/sync")
    public Map<String, Object> syncTemplatesets(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return nucleiCloudSyncService.syncTemplatesets(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/templatesets/{id}/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return nucleiCloudSyncService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/templates")
    public Map<String, Object> listTemplates(@RequestParam(required = false) String q,
                                             @RequestParam(required = false) UUID templatesetId,
                                             @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return nucleiCloudSyncService.listTemplates(AuthContext.tenantId(), q, templatesetId, limit);
    }

    @PostMapping("/templates/sync")
    public Map<String, Object> syncTemplates(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return nucleiCloudSyncService.syncTemplates(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return nucleiCloudSyncService.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }
}
