package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.registry.RegistryRetentionService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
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
 * Wave 85 — Harbor tag retention + immutable tags (control plane).
 */
@RestController
@RequestMapping("/api/v1/registries")
public class RegistryRetentionController {

    private final RegistryRetentionService retentionService;

    public RegistryRetentionController(RegistryRetentionService retentionService) {
        this.retentionService = retentionService;
    }

    @GetMapping("/retention/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return retentionService.summary();
    }

    @GetMapping("/projects/{id}/retention-policy")
    public Map<String, Object> getPolicy(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return retentionService.getPolicy(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PutMapping("/projects/{id}/retention-policy")
    public Map<String, Object> putPolicy(@PathVariable("id") UUID id,
                                         @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return retentionService.upsertPolicy(id, body == null ? Map.of() : body,
                    AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/projects/{id}/retention-policy/preview")
    public Map<String, Object> preview(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return retentionService.preview(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/projects/{id}/retention-policy/execute")
    public Map<String, Object> execute(@PathVariable("id") UUID id,
                                       @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return retentionService.execute(id, body == null ? Map.of() : body,
                    AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/projects/{id}/retention-policy/runs")
    public Map<String, Object> runs(@PathVariable("id") UUID id,
                                    @RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return retentionService.listRuns(id, limit);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @GetMapping("/projects/{id}/immutable-tags")
    public Map<String, Object> listImmutable(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return retentionService.listImmutable(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PostMapping("/projects/{id}/immutable-tags")
    public Map<String, Object> addImmutable(@PathVariable("id") UUID id,
                                            @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return retentionService.addImmutable(id, body,
                    AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @DeleteMapping("/projects/{id}/immutable-tags/{ruleId}")
    public Map<String, Object> deleteImmutable(@PathVariable("id") UUID id,
                                               @PathVariable("ruleId") UUID ruleId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return retentionService.deleteImmutable(id, ruleId,
                    AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/projects/{id}/immutable-tags/evaluate")
    public Map<String, Object> evaluateImmutable(@PathVariable("id") UUID id,
                                                 @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return retentionService.evaluateImmutable(id, body);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }
}
