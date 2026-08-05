package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.TerrascanCatalogSyncService;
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
 * Wave 124 — Terrascan / tfsec IaC policy catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/terrascan")
public class TerrascanCatalogSyncController {

    private final TerrascanCatalogSyncService catalogSync;

    public TerrascanCatalogSyncController(TerrascanCatalogSyncService catalogSync) {
        this.catalogSync = catalogSync;
    }

    @GetMapping("/packs")
    public Map<String, Object> listPacks(@RequestParam(required = false) String q,
                                           @RequestParam(required = false) Boolean bound,
                                           @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listPacks(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/packs/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.summary(AuthContext.tenantId());
    }

    @PostMapping("/packs/sync")
    public Map<String, Object> syncPacks(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncPacks(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/packs/{id}/bind")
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

    @GetMapping("/policies")
    public Map<String, Object> listPolicies(@RequestParam(required = false) String q,
                                            @RequestParam(required = false) UUID packId,
                                            @RequestParam(required = false) String category,
                                            @RequestParam(required = false) String severity,
                                            @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listPolicies(AuthContext.tenantId(), q, packId, category, severity, limit);
    }

    @PostMapping("/policies/sync")
    public Map<String, Object> syncPolicies(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncPolicies(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/cache/lookup")
    public Map<String, Object> lookup(@RequestParam String policyId,
                                      @RequestParam(required = false) String category) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.lookup(policyId, category);
    }
}
