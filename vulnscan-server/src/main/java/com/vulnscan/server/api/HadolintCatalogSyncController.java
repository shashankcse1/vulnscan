package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.HadolintCatalogSyncService;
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
 * Wave 122 — Hadolint Dockerfile rule catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/hadolint")
public class HadolintCatalogSyncController {

    private final HadolintCatalogSyncService catalogSync;

    public HadolintCatalogSyncController(HadolintCatalogSyncService catalogSync) {
        this.catalogSync = catalogSync;
    }

    @GetMapping("/configs")
    public Map<String, Object> listConfigs(@RequestParam(required = false) String q,
                                           @RequestParam(required = false) Boolean bound,
                                           @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listConfigs(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/configs/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.summary(AuthContext.tenantId());
    }

    @PostMapping("/configs/sync")
    public Map<String, Object> syncConfigs(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncConfigs(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/configs/{id}/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return catalogSync.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus status = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(status, msg);
        }
    }

    @GetMapping("/rules")
    public Map<String, Object> listRules(@RequestParam(required = false) String q,
                                         @RequestParam(required = false) UUID configId,
                                         @RequestParam(required = false) String tags,
                                         @RequestParam(required = false) String severity,
                                         @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listRules(AuthContext.tenantId(), q, configId, tags, severity, limit);
    }

    @PostMapping("/rules/sync")
    public Map<String, Object> syncRules(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncRules(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/cache/lookup")
    public Map<String, Object> lookup(@RequestParam String ruleId,
                                      @RequestParam(required = false) String severity,
                                      @RequestParam(required = false) String tags) {
        AuthContext.requireAtLeast(Role.VIEWER);
        if (tags != null && !tags.isBlank() && (ruleId == null || ruleId.isBlank())) {
            return Map.of("found", false, "cue", "ruleId required when filtering by tags");
        }
        return catalogSync.lookup(ruleId, severity);
    }
}
