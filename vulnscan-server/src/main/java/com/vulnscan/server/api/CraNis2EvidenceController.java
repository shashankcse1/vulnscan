package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CraNis2EvidenceService;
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
 * Wave 127 — EU CRA / NIS2 product-security evidence pack lite.
 */
@RestController
@RequestMapping("/api/v1/compliance/cra")
public class CraNis2EvidenceController {

    private final CraNis2EvidenceService evidenceService;

    public CraNis2EvidenceController(CraNis2EvidenceService evidenceService) {
        this.evidenceService = evidenceService;
    }

    @GetMapping("/products")
    public Map<String, Object> listProducts(@RequestParam(required = false) String q,
                                            @RequestParam(required = false) String status,
                                            @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return evidenceService.listProducts(AuthContext.tenantId(), q, status, limit);
    }

    @GetMapping("/products/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return evidenceService.summary(AuthContext.tenantId());
    }

    @PostMapping("/products/sync")
    public Map<String, Object> syncProducts(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evidenceService.syncProducts(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/products/{id}/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return evidenceService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus st = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(st, msg);
        }
    }

    @GetMapping("/obligations")
    public Map<String, Object> listObligations(@RequestParam(required = false) UUID productId,
                                               @RequestParam(required = false) String framework,
                                               @RequestParam(required = false) String status,
                                               @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return evidenceService.listObligations(AuthContext.tenantId(), productId, framework, status, limit);
    }

    @PostMapping("/obligations/sync")
    public Map<String, Object> syncObligations(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evidenceService.syncObligations(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/obligations/evaluate")
    public Map<String, Object> evaluateObligations(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evidenceService.evaluateObligations(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/evidence-packs/generate")
    public Map<String, Object> generateEvidencePack(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return evidenceService.generateEvidencePack(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    e.getMessage() == null ? "bad request" : e.getMessage());
        }
    }

    @GetMapping("/evidence-packs")
    public Map<String, Object> listEvidencePacks(@RequestParam(required = false) UUID productId,
                                                 @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return evidenceService.listEvidencePacks(AuthContext.tenantId(), productId, limit);
    }

    @GetMapping("/evidence-packs/{id}/export")
    public Map<String, Object> exportEvidencePack(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return evidenceService.exportEvidencePack(id, AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        }
    }

    @GetMapping("/readiness")
    public Map<String, Object> readiness() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return evidenceService.readiness(AuthContext.tenantId());
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return evidenceService.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }
}
