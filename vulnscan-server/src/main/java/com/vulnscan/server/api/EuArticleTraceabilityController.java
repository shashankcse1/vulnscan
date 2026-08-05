package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.EuArticleTraceabilityService;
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

/** Wave 181/182 — EU article traceability registry + evidence-completeness engine lite. */
@RestController
@RequestMapping("/api/v1/compliance/eu/articles")
public class EuArticleTraceabilityController {

    private final EuArticleTraceabilityService service;
    private final TenantCryptoEnvelopeService envelopeService;

    public EuArticleTraceabilityController(EuArticleTraceabilityService service,
                                           TenantCryptoEnvelopeService envelopeService) {
        this.service = service;
        this.envelopeService = envelopeService;
    }

    @GetMapping
    public Map<String, Object> list(@RequestParam(required = false) String framework,
                                    @RequestParam(required = false) String status,
                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.list(AuthContext.tenantId(), framework, status, limit));
    }

    /** Wave 196 — cross-tenant fetch is denied by TenantAccessGuard (403), unknown id is 404. */
    @GetMapping("/{id}")
    public Map<String, Object> get(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return wrap(service.get(id, AuthContext.tenantId()));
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

    /** Wave 197 — {@code envelope=true} seals the board pack under the calling tenant's data key. */
    @GetMapping("/export")
    public Map<String, Object> export(@RequestParam(defaultValue = "false") boolean envelope) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> data = service.export(AuthContext.tenantId());
        if (envelope) {
            return wrap(envelopeService.sealExport(
                    AuthContext.tenantId(), "EU_ARTICLE_TRACE_BOARD_PACK", data));
        }
        return wrap(data);
    }

    @PostMapping("/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euArticles", data);
        return out;
    }
}
