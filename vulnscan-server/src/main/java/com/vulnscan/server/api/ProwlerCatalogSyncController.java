package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.ProwlerCatalogSyncService;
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
 * Wave 114 — Prowler CSPM provider / check catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/prowler")
public class ProwlerCatalogSyncController {

    private final ProwlerCatalogSyncService catalogSync;

    public ProwlerCatalogSyncController(ProwlerCatalogSyncService catalogSync) {
        this.catalogSync = catalogSync;
    }

    @GetMapping("/providers")
    public Map<String, Object> listProviders(@RequestParam(required = false) String q,
                                           @RequestParam(required = false) Boolean bound,
                                           @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listProviders(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/providers/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.summary(AuthContext.tenantId());
    }

    @PostMapping("/providers/sync")
    public Map<String, Object> syncProviders(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncProviders(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/providers/{id}/bind")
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

    @GetMapping("/checks")
    public Map<String, Object> listChecks(@RequestParam(required = false) String q,
                                              @RequestParam(required = false) UUID providerId,
                                              @RequestParam(required = false) String tags,
                                              @RequestParam(required = false) String severity,
                                              @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listChecks(AuthContext.tenantId(), q, providerId, tags, severity, limit);
    }

    @PostMapping("/checks/sync")
    public Map<String, Object> syncChecks(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncChecks(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/cache/lookup")
    public Map<String, Object> lookup(@RequestParam String checkId,
                                      @RequestParam(required = false) String cloudService) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.lookup(checkId, cloudService);
    }
}
