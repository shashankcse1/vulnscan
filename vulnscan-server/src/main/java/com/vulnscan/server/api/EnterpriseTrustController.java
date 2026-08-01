package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.retention.DataRetentionService;
import com.vulnscan.engine.security.SecurityProperties;
import com.vulnscan.engine.suppress.SuppressionService;
import com.vulnscan.engine.tenant.TenantExportService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 33 — enterprise trust: dual-control suppressions, retention, tenant export, access controls.
 */
@RestController
@RequestMapping("/api/v1")
public class EnterpriseTrustController {

    private final SuppressionService suppressionService;
    private final DataRetentionService dataRetentionService;
    private final TenantExportService tenantExportService;
    private final SecurityProperties securityProperties;
    private final AuditService auditService;

    public EnterpriseTrustController(SuppressionService suppressionService,
                                     DataRetentionService dataRetentionService,
                                     TenantExportService tenantExportService,
                                     SecurityProperties securityProperties,
                                     AuditService auditService) {
        this.suppressionService = suppressionService;
        this.dataRetentionService = dataRetentionService;
        this.tenantExportService = tenantExportService;
        this.securityProperties = securityProperties;
        this.auditService = auditService;
    }

    @GetMapping("/suppressions/pending")
    public List<SuppressionEntity> pendingSuppressions() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return suppressionService.listPending();
    }

    @PostMapping("/suppressions/{id}/approve")
    public SuppressionEntity approve(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        SuppressionEntity e = suppressionService.approve(id, AuthContext.subject());
        auditService.record("SUPPRESSION_APPROVED", AuthContext.subject(), "Suppression",
                id.toString(), e.getFingerprint(), AuthContext.tenantId());
        return e;
    }

    @PostMapping("/suppressions/{id}/reject")
    public SuppressionEntity reject(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        SuppressionEntity e = suppressionService.reject(id, AuthContext.subject());
        auditService.record("SUPPRESSION_REJECTED", AuthContext.subject(), "Suppression",
                id.toString(), e.getFingerprint(), AuthContext.tenantId());
        return e;
    }

    @GetMapping("/admin/retention")
    public Map<String, Object> retentionPolicy() {
        AuthContext.requireAtLeast(Role.ADMIN);
        return dataRetentionService.policy();
    }

    @PostMapping("/admin/retention/purge")
    public Map<String, Object> retentionPurge(@RequestParam(defaultValue = "true") boolean dryRun) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return dataRetentionService.purge(dryRun, AuthContext.subject());
    }

    @GetMapping(value = "/tenants/{id}/export", produces = "application/x-ndjson")
    public ResponseEntity<String> tenantExport(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        String body = tenantExportService.exportNdjson(id);
        auditService.record("TENANT_EXPORT", AuthContext.subject(), "Tenant", id.toString(), "ndjson");
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"tenant-" + id + ".ndjson\"")
                .contentType(MediaType.parseMediaType("application/x-ndjson"))
                .body(body);
    }

    @GetMapping("/admin/access-controls")
    public Map<String, Object> accessControls() {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> m = new LinkedHashMap<>();
        List<String> cidrs = securityProperties.getAllowedCidrs();
        m.put("allowedCidrCount", cidrs == null ? 0 : cidrs.size());
        m.put("allowlistArmed", cidrs != null && !cidrs.isEmpty());
        m.put("apiRateLimitPerMinute", securityProperties.getApiRateLimitPerMinute());
        m.put("mtlsRequired", securityProperties.isMtlsRequired());
        m.put("mtlsAllowedDnCount", securityProperties.getMtlsAllowedDns() == null
                ? 0 : securityProperties.getMtlsAllowedDns().size());
        m.put("suppressionDualControl", suppressionService.requireApproval());
        m.put("retention", dataRetentionService.policy());
        m.put("cue", "Wave 33+35 enterprise access controls (CIDR + rate limit + dual-control + mTLS)");
        return m;
    }
}
