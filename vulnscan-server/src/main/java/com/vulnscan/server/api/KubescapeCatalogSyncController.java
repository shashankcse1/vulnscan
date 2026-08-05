package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.KubescapeCatalogSyncService;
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
 * Wave 126 — Kubescape framework / control catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/kubescape")
public class KubescapeCatalogSyncController {

    private final KubescapeCatalogSyncService catalogSync;

    public KubescapeCatalogSyncController(KubescapeCatalogSyncService catalogSync) {
        this.catalogSync = catalogSync;
    }

    @GetMapping("/frameworks")
    public Map<String, Object> listFrameworks(@RequestParam(required = false) String q,
                                                @RequestParam(required = false) Boolean bound,
                                                @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listFrameworks(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/frameworks/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.summary(AuthContext.tenantId());
    }

    @PostMapping("/frameworks/sync")
    public Map<String, Object> syncFrameworks(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncFrameworks(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/frameworks/{id}/bind")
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

    @GetMapping("/controls")
    public Map<String, Object> listControls(@RequestParam(required = false) String q,
                                            @RequestParam(required = false) UUID frameworkId,
                                            @RequestParam(required = false) String tags,
                                            @RequestParam(required = false) String severity,
                                            @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.listControls(AuthContext.tenantId(), q, frameworkId, tags, severity, limit);
    }

    @PostMapping("/controls/sync")
    public Map<String, Object> syncControls(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.syncControls(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return catalogSync.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/cache/lookup")
    public Map<String, Object> lookup(@RequestParam String controlId,
                                        @RequestParam(required = false) String category) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return catalogSync.lookup(controlId, category);
    }
}
