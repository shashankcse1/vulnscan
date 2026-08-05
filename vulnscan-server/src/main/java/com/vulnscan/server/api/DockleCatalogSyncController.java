package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.DockleCatalogSyncService;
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
 * Wave 123 — Dockle CIS Docker image best-practice catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/dockle")
public class DockleCatalogSyncController {

    private final DockleCatalogSyncService catalogSync;

    public DockleCatalogSyncController(DockleCatalogSyncService catalogSync) {
        this.catalogSync = catalogSync;
    }

    @GetMapping("/benchmarks")
    public Map<String, Object> listBenchmarks(@RequestParam(required = false) String q,
                                              @RequestParam(required = false) Boolean bound,
                                              @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listBenchmarks(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/benchmarks/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.summary(AuthContext.tenantId());
    }

    @PostMapping("/benchmarks/sync")
    public Map<String, Object> syncBenchmarks(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncBenchmarks(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/benchmarks/{id}/bind")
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
                                          @RequestParam(required = false) UUID benchmarkId,
                                          @RequestParam(required = false) String tags,
                                          @RequestParam(required = false) String severity,
                                          @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listChecks(AuthContext.tenantId(), q, benchmarkId, tags, severity, limit);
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
                                      @RequestParam(required = false) String severity) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.lookup(checkId, severity);
    }
}
