package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.ci.SecretScanningPatternService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;
import java.util.UUID;

/**
 * Wave 82 — GHAS custom patterns + push-protection policy catalog lite.
 */
@RestController
@RequestMapping("/api/v1/ci/secret-scanning")
public class SecretScanningPatternController {

    private final SecretScanningPatternService service;

    public SecretScanningPatternController(SecretScanningPatternService service) {
        this.service = service;
    }

    @GetMapping("/patterns")
    public Map<String, Object> listPatterns(@RequestParam(required = false) String q,
                                            @RequestParam(required = false) Boolean enabled,
                                            @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.listPatterns(AuthContext.tenantId(), q, enabled, limit);
    }

    @GetMapping("/patterns/summary")
    public Map<String, Object> patternsSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.patternsSummary(AuthContext.tenantId());
    }

    @PostMapping("/patterns/sync")
    public Map<String, Object> syncPatterns(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return service.syncPatterns(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/patterns")
    public Map<String, Object> createPattern(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return service.createPattern(body, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/patterns/{id}/bind")
    public Map<String, Object> bindPattern(@PathVariable("id") UUID id,
                                           @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return service.bindPattern(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/push-protection")
    public Map<String, Object> listPolicies(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.listPolicies(AuthContext.tenantId(), limit);
    }

    @PutMapping("/push-protection")
    public Map<String, Object> upsertPolicy(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return service.upsertPolicy(body, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/push-protection/preview")
    public Map<String, Object> preview(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return service.preview(body == null ? Map.of() : body, AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/push-protection/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return service.evaluate(body == null ? Map.of() : body, AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }
}
