package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.SignedEvidenceCapsuleService;
import com.vulnscan.engine.tenant.TenantCryptoEnvelopeService;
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

/** Wave 137 — signed auditor evidence capsules lite. */
@RestController
@RequestMapping("/api/v1/compliance/capsules")
public class SignedEvidenceCapsuleController {

    private final SignedEvidenceCapsuleService service;
    private final TenantCryptoEnvelopeService envelopeService;

    public SignedEvidenceCapsuleController(SignedEvidenceCapsuleService service,
                                           TenantCryptoEnvelopeService envelopeService) {
        this.service = service;
        this.envelopeService = envelopeService;
    }

    @GetMapping("/keys")
    public Map<String, Object> listKeys() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listKeys());
    }

    @PostMapping("/keys/ensure")
    public Map<String, Object> ensureKey() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.ensureKey(AuthContext.tenantId(), AuthContext.subject()));
    }

    @GetMapping
    public Map<String, Object> list(@RequestParam(required = false) String capsuleType,
                                    @RequestParam(required = false) String status,
                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.list(AuthContext.tenantId(), capsuleType, status, limit));
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.summary(AuthContext.tenantId()));
    }

    @PostMapping("/seal")
    public Map<String, Object> seal(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.seal(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/verify")
    public Map<String, Object> verify(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return wrap(service.verify(body, AuthContext.tenantId()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    e.getMessage() == null ? "bad request" : e.getMessage());
        }
    }

    /** Wave 286 — batch verify multiple capsules. */
    @PostMapping("/verify-batch")
    public Map<String, Object> verifyBatch(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return wrap(service.verifyBatch(body, AuthContext.tenantId()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    e.getMessage() == null ? "bad request" : e.getMessage());
        }
    }

    /** Wave 286 — capsule custody chain (SEALED → EXPORT → RECEIPT → WAREHOUSE). */
    @GetMapping("/{id}/custody")
    public Map<String, Object> custody(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return wrap(service.custody(id, AuthContext.tenantId()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        }
    }

    /**
     * Wave 196 — another tenant's capsule is denied (403) by TenantAccessGuard.
     * Wave 197 — {@code envelope=true} seals the export payload under the calling tenant's data key.
     */
    @GetMapping("/{id}/export")
    public Map<String, Object> export(@PathVariable("id") UUID id,
                                      @RequestParam(defaultValue = "false") boolean envelope) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> data;
        try {
            data = service.exportCapsule(id, AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        }
        if (envelope) {
            return wrap(envelopeService.sealExport(
                    AuthContext.tenantId(), "EVIDENCE_CAPSULE_SNEAKERNET", data));
        }
        return wrap(data);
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

    @GetMapping("/readiness")
    public Map<String, Object> readiness() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.readiness(AuthContext.tenantId()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("capsules", data);
        return out;
    }
}
