package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CsafAdvisoryExportService;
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

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 131 — CSAF 2.0 advisory export lite for CRA Art.10.
 */
@RestController
@RequestMapping("/api/v1/compliance/csaf")
public class CsafAdvisoryExportController {

    private final CsafAdvisoryExportService service;

    public CsafAdvisoryExportController(CsafAdvisoryExportService service) {
        this.service = service;
    }

    @GetMapping("/advisories")
    public Map<String, Object> listAdvisories(@RequestParam(required = false) String q,
                                              @RequestParam(required = false) String status,
                                              @RequestParam(required = false) String category,
                                              @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listAdvisories(AuthContext.tenantId(), q, status, category, limit));
    }

    @GetMapping("/advisories/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.summary(AuthContext.tenantId()));
    }

    @PostMapping("/advisories/sync")
    public Map<String, Object> syncAdvisories(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.syncAdvisories(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/advisories/generate")
    public Map<String, Object> generateAdvisory(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.generateAdvisory(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    e.getMessage() == null ? "bad request" : e.getMessage());
        }
    }

    @PostMapping("/advisories/{id}/publish")
    public Map<String, Object> publishAdvisory(@PathVariable("id") UUID id,
                                               @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.publishAdvisory(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus st = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(st, msg);
        }
    }

    @GetMapping("/advisories/{id}/export")
    public Map<String, Object> exportAdvisory(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return wrap(service.exportAdvisory(id, AuthContext.tenantId()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        }
    }

    @GetMapping("/provider-metadata")
    public Map<String, Object> providerMetadata() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.providerMetadata());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("csafExport", data);
        return out;
    }
}
