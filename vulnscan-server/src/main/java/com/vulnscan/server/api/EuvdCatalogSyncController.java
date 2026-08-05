package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.EuvdCatalogSyncService;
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
 * Wave 136 — EUVD / EU-sovereign vulnerability feed catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/euvd")
public class EuvdCatalogSyncController {

    private final EuvdCatalogSyncService catalogSync;

    public EuvdCatalogSyncController(EuvdCatalogSyncService catalogSync) {
        this.catalogSync = catalogSync;
    }

    @GetMapping("/feeds")
    public Map<String, Object> listFeeds(@RequestParam(required = false) String q,
                                         @RequestParam(required = false) Boolean bound,
                                         @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listFeeds(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/feeds/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.summary(AuthContext.tenantId());
    }

    @PostMapping("/feeds/sync")
    public Map<String, Object> syncFeeds(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncFeeds(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/feeds/{id}/bind")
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

    @GetMapping("/advisories")
    public Map<String, Object> listAdvisories(@RequestParam(required = false) String q,
                                              @RequestParam(required = false) UUID feedId,
                                              @RequestParam(required = false) String severity,
                                              @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listAdvisories(AuthContext.tenantId(), q, feedId, severity, limit);
    }

    @PostMapping("/advisories/sync")
    public Map<String, Object> syncAdvisories(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncAdvisories(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/cache/lookup")
    public Map<String, Object> lookup(@RequestParam(required = false) String vulnId,
                                      @RequestParam(required = false) String cve) {
        AuthContext.requireAtLeast(Role.VIEWER);
        if ((vulnId == null || vulnId.isBlank()) && (cve == null || cve.isBlank())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "vulnId or cve required");
        }
        return catalogSync.lookup(vulnId, cve);
    }
}
