package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.Nis2IncidentNotificationService;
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
 * Wave 138 — NIS2 Art.23 incident notification workflow lite.
 */
@RestController
@RequestMapping("/api/v1/compliance/nis2")
public class Nis2IncidentNotificationController {

    private final Nis2IncidentNotificationService service;

    public Nis2IncidentNotificationController(Nis2IncidentNotificationService service) {
        this.service = service;
    }

    @GetMapping("/incidents")
    public Map<String, Object> listIncidents(@RequestParam(required = false) String q,
                                             @RequestParam(required = false) String status,
                                             @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listIncidents(AuthContext.tenantId(), q, status, limit));
    }

    @GetMapping("/incidents/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.summary(AuthContext.tenantId()));
    }

    @PostMapping("/incidents/sync")
    public Map<String, Object> syncIncidents(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.syncIncidents(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/incidents")
    public Map<String, Object> createIncident(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.createIncident(body, AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    e.getMessage() == null ? "bad request" : e.getMessage());
        }
    }

    @PostMapping("/incidents/{id}/transition")
    public Map<String, Object> transition(@PathVariable("id") UUID id,
                                          @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.transitionIncident(id, body, AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus st = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(st, msg);
        }
    }

    @PostMapping("/incidents/evaluate-sla")
    public Map<String, Object> evaluateSla(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.evaluateSla(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @GetMapping("/incidents/{id}/timeline")
    public Map<String, Object> timeline(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return wrap(service.timeline(id, AuthContext.tenantId()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        }
    }

    @GetMapping("/policy")
    public Map<String, Object> policy() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.policy());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @GetMapping("/readiness")
    public Map<String, Object> readiness() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.readiness(AuthContext.tenantId()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nis2", data);
        return out;
    }
}
