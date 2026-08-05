package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.license.SpdxLicenseListSyncService;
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
 * Wave 107 — SPDX License List catalog sync lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/spdx")
public class SpdxLicenseListSyncController {

    private final SpdxLicenseListSyncService service;

    public SpdxLicenseListSyncController(SpdxLicenseListSyncService service) {
        this.service = service;
    }

    @GetMapping("/lists")
    public Map<String, Object> listLists(@RequestParam(required = false) String q,
                                         @RequestParam(required = false) Boolean bound,
                                         @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.listLists(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/lists/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.summary(AuthContext.tenantId());
    }

    @PostMapping("/lists/sync")
    public Map<String, Object> syncLists(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.syncLists(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/lists/{id}/bind")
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

    @GetMapping("/licenses")
    public Map<String, Object> listLicenses(@RequestParam(required = false) String q,
                                            @RequestParam(required = false) UUID listId,
                                            @RequestParam(required = false) Boolean osi,
                                            @RequestParam(required = false) Boolean deprecated,
                                            @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.listLicenses(AuthContext.tenantId(), q, listId, osi, deprecated, limit);
    }

    @PostMapping("/licenses/sync")
    public Map<String, Object> syncLicenses(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.syncLicenses(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }
}
