package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.KubeHunterCatalogSyncService;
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
 * Wave 118 — kube-hunter attack-surface suite / control catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/kube-hunter")
public class KubeHunterCatalogSyncController {

    private final KubeHunterCatalogSyncService catalogSync;

    public KubeHunterCatalogSyncController(KubeHunterCatalogSyncService catalogSync) {
        this.catalogSync = catalogSync;
    }

    @GetMapping("/suites")
    public Map<String, Object> listSuites(@RequestParam(required = false) String q,
                                           @RequestParam(required = false) Boolean bound,
                                           @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listSuites(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/suites/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.summary(AuthContext.tenantId());
    }

    @PostMapping("/suites/sync")
    public Map<String, Object> syncSuites(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncSuites(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/suites/{id}/bind")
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

    @GetMapping("/vulns")
    public Map<String, Object> listVulns(@RequestParam(required = false) String q,
                                              @RequestParam(required = false) UUID suiteId,
                                              @RequestParam(required = false) String tags,
                                              @RequestParam(required = false) String severity,
                                              @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listVulns(AuthContext.tenantId(), q, suiteId, tags, severity, limit);
    }

    @PostMapping("/vulns/sync")
    public Map<String, Object> syncVulns(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncVulns(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/cache/lookup")
    public Map<String, Object> lookup(@RequestParam String vid,
                                      @RequestParam(required = false) String category) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.lookup(vid, category);
    }
}
