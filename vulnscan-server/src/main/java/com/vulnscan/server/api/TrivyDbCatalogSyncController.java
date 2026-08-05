package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.TrivyDbCatalogSyncService;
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
 * Wave 108 — Trivy vulnerability DB catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/trivy")
public class TrivyDbCatalogSyncController {

    private final TrivyDbCatalogSyncService service;

    public TrivyDbCatalogSyncController(TrivyDbCatalogSyncService service) {
        this.service = service;
    }

    @GetMapping("/mirrors")
    public Map<String, Object> listMirrors(@RequestParam(required = false) String q,
                                           @RequestParam(required = false) Boolean bound,
                                           @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.listMirrors(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/mirrors/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.summary(AuthContext.tenantId());
    }

    @PostMapping("/mirrors/sync")
    public Map<String, Object> syncMirrors(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.syncMirrors(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/mirrors/{id}/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return service.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus status = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(status, msg);
        }
    }

    @GetMapping("/advisories")
    public Map<String, Object> listAdvisories(@RequestParam(required = false) String q,
                                              @RequestParam(required = false) UUID mirrorId,
                                              @RequestParam(required = false) String ecosystem,
                                              @RequestParam(required = false) String severity,
                                              @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.listAdvisories(AuthContext.tenantId(), q, mirrorId, ecosystem, severity, limit);
    }

    @PostMapping("/advisories/sync")
    public Map<String, Object> syncAdvisories(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.syncAdvisories(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/cache/lookup")
    public Map<String, Object> lookup(@RequestParam String vulnId,
                                      @RequestParam(required = false) String packageName) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.lookup(vulnId, packageName);
    }
}
