package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.TruffleHogCatalogSyncService;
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
 * Wave 111 — TruffleHog vulnerability DB catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/trufflehog")
public class TruffleHogCatalogSyncController {

    private final TruffleHogCatalogSyncService service;

    public TruffleHogCatalogSyncController(TruffleHogCatalogSyncService service) {
        this.service = service;
    }

    @GetMapping("/sources")
    public Map<String, Object> listSources(@RequestParam(required = false) String q,
                                           @RequestParam(required = false) Boolean bound,
                                           @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.listSources(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/sources/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.summary(AuthContext.tenantId());
    }

    @PostMapping("/sources/sync")
    public Map<String, Object> syncSources(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.syncSources(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/sources/{id}/bind")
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

    @GetMapping("/detectors")
    public Map<String, Object> listDetectors(@RequestParam(required = false) String q,
                                              @RequestParam(required = false) UUID sourceId,
                                              @RequestParam(required = false) String tags,
                                              @RequestParam(required = false) String severity,
                                              @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.listDetectors(AuthContext.tenantId(), q, sourceId, tags, severity, limit);
    }

    @PostMapping("/detectors/sync")
    public Map<String, Object> syncDetectors(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.syncDetectors(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/cache/lookup")
    public Map<String, Object> lookup(@RequestParam String detectorId,
                                      @RequestParam(required = false) String includeFilter) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.lookup(detectorId, includeFilter);
    }
}
