package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.supplychain.SigstoreProvenanceService;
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
 * Wave 92 — Sigstore/SLSA provenance control-plane deepen lite.
 */
@RestController
@RequestMapping("/api/v1/supply-chain/sigstore")
public class SigstoreProvenanceController {

    private final SigstoreProvenanceService sigstoreProvenanceService;

    public SigstoreProvenanceController(SigstoreProvenanceService sigstoreProvenanceService) {
        this.sigstoreProvenanceService = sigstoreProvenanceService;
    }

    @GetMapping("/catalog")
    public Map<String, Object> list(@RequestParam(required = false) String q,
                                    @RequestParam(required = false) Boolean bound,
                                    @RequestParam(required = false) Boolean passed,
                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sigstoreProvenanceService.list(AuthContext.tenantId(), q, bound, passed, limit);
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sigstoreProvenanceService.summary(AuthContext.tenantId());
    }

    @PostMapping("/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return sigstoreProvenanceService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/catalog")
    public Map<String, Object> upload(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return sigstoreProvenanceService.upload(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/catalog/{id}/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return sigstoreProvenanceService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/catalog/{id}/evaluate")
    public Map<String, Object> evaluate(@PathVariable("id") UUID id,
                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return sigstoreProvenanceService.evaluate(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/evaluations")
    public Map<String, Object> evaluations(@RequestParam(required = false) UUID applicationId,
                                           @RequestParam(required = false) UUID catalogId,
                                           @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sigstoreProvenanceService.evaluations(
                AuthContext.tenantId(), applicationId, catalogId, limit);
    }

    @GetMapping("/export")
    public Map<String, Object> export(@RequestParam(defaultValue = "json") String format,
                                      @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sigstoreProvenanceService.export(AuthContext.tenantId(), format, limit);
    }
}
