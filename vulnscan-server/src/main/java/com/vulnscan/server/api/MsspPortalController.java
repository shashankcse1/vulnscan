package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.mssp.MsspPortalService;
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
 * Wave 198/199 — MSSP portal lite + customer evidence handoff.
 * Not full MSSP portal SaaS / not encrypted multi-tenant isolation product.
 */
@RestController
@RequestMapping("/api/v1/mssp/portal")
public class MsspPortalController {

    private final MsspPortalService service;

    public MsspPortalController(MsspPortalService service) {
        this.service = service;
    }

    @GetMapping("/customers")
    public Map<String, Object> customers(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.customers(AuthContext.tenantId(), limit));
    }

    /** Cross-tenant customer reads are denied (403) by TenantAccessGuard. */
    @GetMapping("/customers/{id}")
    public Map<String, Object> customer(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return wrap(service.customer(id, AuthContext.tenantId()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        }
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.summary(AuthContext.tenantId()));
    }

    @GetMapping("/readiness")
    public Map<String, Object> readiness() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.readiness(AuthContext.tenantId()));
    }

    @GetMapping("/handoffs")
    public Map<String, Object> handoffs(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.handoffs(AuthContext.tenantId(), limit));
    }

    /** Wave 199 — hashed JSON evidence manifest, optionally sealed for the customer tenant. */
    @PostMapping("/handoff")
    public Map<String, Object> handoff(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.handoff(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus st = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(st, msg);
        }
    }

    /** Wave 212 — live hard-tenancy isolation drill. */
    @PostMapping("/isolation-drill")
    public Map<String, Object> isolationDrill(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.isolationDrill(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @GetMapping("/isolation-drill/latest")
    public Map<String, Object> latestIsolationDrill() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.latestIsolationDrill(AuthContext.tenantId()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("msspPortal", data);
        return out;
    }
}
