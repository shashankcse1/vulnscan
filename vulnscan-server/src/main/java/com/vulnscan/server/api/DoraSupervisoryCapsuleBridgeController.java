package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.DoraSupervisoryCapsuleBridgeService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 163 — DORA supervisory pack → evidence capsule seal bridge lite. */
@RestController
@RequestMapping("/api/v1/compliance/dora/supervisory-capsules")
public class DoraSupervisoryCapsuleBridgeController {

    private final DoraSupervisoryCapsuleBridgeService service;

    public DoraSupervisoryCapsuleBridgeController(DoraSupervisoryCapsuleBridgeService service) {
        this.service = service;
    }

    @GetMapping
    public Map<String, Object> list(@RequestParam(required = false) String status,
                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listLinks(AuthContext.tenantId(), status, limit));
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

    @GetMapping("/links")
    public Map<String, Object> links(@RequestParam(required = false) String status,
                                     @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listLinks(AuthContext.tenantId(), status, limit));
    }

    @PostMapping("/seal")
    public Map<String, Object> seal(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.seal(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException | IllegalStateException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus st = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(st, msg);
        }
    }

    @PostMapping("/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("doraCapsule", data);
        return out;
    }
}
