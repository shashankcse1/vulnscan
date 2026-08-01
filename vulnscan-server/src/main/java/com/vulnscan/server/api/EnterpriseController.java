package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.AuditEventEntity;
import com.vulnscan.core.entity.ScheduleEntity;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.core.entity.TenantEntity;
import com.vulnscan.core.entity.TenantMembershipEntity;
import com.vulnscan.core.entity.InvoiceEntity;
import com.vulnscan.engine.application.ApplicationService;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.billing.BillingService;
import com.vulnscan.engine.fix.FixPrService;
import com.vulnscan.engine.sbom.SbomReevalService;
import com.vulnscan.engine.schedule.ScheduleService;
import com.vulnscan.engine.secrets.SecretLifecycleService;
import com.vulnscan.engine.program.ExceptionRegisterService;
import com.vulnscan.engine.service.ScanService;
import com.vulnscan.engine.suppress.SuppressionService;
import com.vulnscan.engine.tenant.TenantService;
import com.vulnscan.engine.ticket.TicketingService;
import com.vulnscan.engine.webhook.WebhookService;
import com.vulnscan.server.security.AuthContext;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1")
public class EnterpriseController {

    private final SuppressionService suppressionService;
    private final ScheduleService scheduleService;
    private final ApplicationService applicationService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final SbomReevalService sbomReevalService;
    private final TenantService tenantService;
    private final FixPrService fixPrService;
    private final ScanService scanService;
    private final BillingService billingService;
    private final SecretLifecycleService secretLifecycleService;
    private final TicketingService ticketingService;
    private final WebhookService webhookService;
    private final ExceptionRegisterService exceptionRegisterService;

    public EnterpriseController(SuppressionService suppressionService,
                                ScheduleService scheduleService,
                                ApplicationService applicationService,
                                AuditService auditService,
                                ObjectMapper objectMapper,
                                SbomReevalService sbomReevalService,
                                TenantService tenantService,
                                FixPrService fixPrService,
                                ScanService scanService,
                                BillingService billingService,
                                SecretLifecycleService secretLifecycleService,
                                TicketingService ticketingService,
                                WebhookService webhookService,
                                ExceptionRegisterService exceptionRegisterService) {
        this.suppressionService = suppressionService;
        this.scheduleService = scheduleService;
        this.applicationService = applicationService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.sbomReevalService = sbomReevalService;
        this.tenantService = tenantService;
        this.fixPrService = fixPrService;
        this.scanService = scanService;
        this.billingService = billingService;
        this.secretLifecycleService = secretLifecycleService;
        this.ticketingService = ticketingService;
        this.webhookService = webhookService;
        this.exceptionRegisterService = exceptionRegisterService;
    }

    @GetMapping("/suppressions")
    public List<SuppressionEntity> suppressions() {
        return suppressionService.list();
    }

    @GetMapping("/exceptions")
    public Map<String, Object> exceptionRegister() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return exceptionRegisterService.register();
    }

    @PostMapping("/suppressions")
    public SuppressionEntity createSuppression(@RequestBody Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Instant expires = body.containsKey("expiresOn") ? Instant.parse(body.get("expiresOn")) : null;
        SuppressionEntity e = suppressionService.create(
                body.get("fingerprint"),
                body.getOrDefault("reason", "accepted risk"),
                body.get("reasonCode"),
                body.get("ticket"),
                expires,
                body.getOrDefault("createdBy", AuthContext.subject()),
                AuthContext.tenantId());
        String auditDetail = e.getReasonCode() + ":" + e.getFingerprint() + ":" + e.getStatus();
        auditService.record("SUPPRESSION_CREATED", e.getCreatedBy(), "Suppression", e.getId().toString(), auditDetail,
                AuthContext.tenantId());
        return e;
    }

    /** Wave 29 — suppression lifecycle delete (DefectDojo-style waiver revoke). */
    @DeleteMapping("/suppressions/{id}")
    public Map<String, Object> deleteSuppression(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        boolean ok = suppressionService.delete(id);
        if (ok) {
            auditService.record("SUPPRESSION_DELETED", AuthContext.subject(), "Suppression", id.toString(), "deleted");
        }
        return Map.of("deleted", ok, "id", id.toString());
    }

    @DeleteMapping("/suppressions")
    public Map<String, Object> deleteSuppressionByFingerprint(@RequestParam String fingerprint) {
        AuthContext.requireAtLeast(Role.ANALYST);
        boolean ok = suppressionService.deleteByFingerprint(fingerprint);
        if (ok) {
            auditService.record("SUPPRESSION_DELETED", AuthContext.subject(), "Suppression", fingerprint, "by-fingerprint");
        }
        return Map.of("deleted", ok, "fingerprint", fingerprint);
    }

    @GetMapping("/schedules")
    public List<ScheduleEntity> schedules() {
        return scheduleService.list();
    }

    @PostMapping("/schedules")
    public ScheduleEntity createSchedule(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        ScanTargetType type = ScanTargetType.valueOf(String.valueOf(body.get("targetType")));
        @SuppressWarnings("unchecked")
        Map<String, String> options = body.get("options") instanceof Map<?, ?> m
                ? m.entrySet().stream().collect(Collectors.toMap(e -> String.valueOf(e.getKey()), e -> String.valueOf(e.getValue())))
                : Map.of();
        ScheduleEntity e = scheduleService.create(String.valueOf(body.get("cron")), type,
                String.valueOf(body.get("target")), options);
        auditService.record("SCHEDULE_CREATED", AuthContext.subject(), "Schedule", e.getId().toString(), e.getCron(),
                AuthContext.tenantId());
        return e;
    }

    @DeleteMapping("/schedules/{id}")
    public ResponseEntity<Void> deleteSchedule(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        boolean deleted = scheduleService.delete(id);
        if (!deleted) {
            return ResponseEntity.notFound().build();
        }
        auditService.record("SCHEDULE_DELETED", AuthContext.subject(), "Schedule", id.toString(), "deleted",
                AuthContext.tenantId());
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/applications")
    public List<ApplicationEntity> apps() {
        return applicationService.list();
    }

    @GetMapping("/applications/{id}")
    public Map<String, Object> appDetail(@PathVariable UUID id) {
        return applicationService.detail(id);
    }

    @PostMapping("/applications")
    public ApplicationEntity createApp(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        @SuppressWarnings("unchecked")
        List<String> repoIds = body.get("repositoryIds") instanceof List<?> l
                ? l.stream().map(String::valueOf).toList() : List.of();
        List<UUID> ids = repoIds.stream().map(UUID::fromString).toList();
        Integer criticality = null;
        if (body.get("criticality") instanceof Number n) {
            criticality = n.intValue();
        } else if (body.get("criticality") != null) {
            try {
                criticality = Integer.parseInt(String.valueOf(body.get("criticality")));
            } catch (NumberFormatException ignored) {
            }
        }
        String tags = body.get("tags") == null ? null : String.valueOf(body.get("tags"));
        ApplicationEntity app = applicationService.create(
                String.valueOf(body.get("name")),
                String.valueOf(body.getOrDefault("owners", "")),
                ids,
                AuthContext.tenantId(),
                criticality,
                tags);
        auditService.record("APP_CREATED", AuthContext.subject(), "Application", app.getId().toString(), app.getName(),
                AuthContext.tenantId());
        return app;
    }

    @PostMapping("/applications/{id}/recompute")
    public ApplicationEntity recompute(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return applicationService.recomputeRisk(id);
    }

    @GetMapping("/audit")
    public List<AuditEventEntity> audit() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return auditService.recent(AuthContext.tenantId());
    }

    /** NDJSON audit stream for SIEM ingest ({@code since} ISO-8601, {@code limit} max 5000). */
    @GetMapping(value = "/audit/export", produces = "application/x-ndjson")
    public ResponseEntity<String> auditExport(
            @RequestParam(required = false) Instant since,
            @RequestParam(defaultValue = "1000") int limit) throws Exception {
        AuthContext.requireAtLeast(Role.ANALYST);
        StringBuilder sb = new StringBuilder();
        for (AuditEventEntity e : auditService.exportSince(since, limit, AuthContext.tenantId())) {
            sb.append(objectMapper.writeValueAsString(auditService.toSiemLine(e))).append('\n');
        }
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"vulnscan-audit.ndjson\"")
                .contentType(MediaType.parseMediaType("application/x-ndjson"))
                .body(sb.toString());
    }

    @GetMapping("/sboms")
    public List<Map<String, Object>> sboms(@RequestParam(defaultValue = "50") int limit) {
        return sbomReevalService.list(limit);
    }

    @PostMapping("/sboms/{id}/reeval")
    public Map<String, Object> reeval(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return sbomReevalService.reevaluate(id);
    }

    @PostMapping("/sboms/reeval-all")
    public Map<String, Object> reevalAll(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return sbomReevalService.reevaluateAll(limit);
    }

    @GetMapping("/tenants")
    public List<TenantEntity> tenants() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return tenantService.list();
    }

    @PostMapping("/tenants")
    public TenantEntity createTenant(@RequestBody Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        TenantEntity t = tenantService.create(body.get("slug"), body.getOrDefault("name", body.get("slug")));
        auditService.record("TENANT_CREATED", AuthContext.subject(), "Tenant", t.getId().toString(), t.getSlug());
        return t;
    }

    @GetMapping("/tenants/{id}/members")
    public List<TenantMembershipEntity> members(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return tenantService.listMembers(id);
    }

    @PostMapping("/tenants/{id}/members")
    public TenantMembershipEntity addMember(@PathVariable UUID id, @RequestBody Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Role role = Role.valueOf(body.getOrDefault("role", "ANALYST").toUpperCase());
        return tenantService.addMember(id, body.get("subject"), role);
    }

    @GetMapping("/tenants/{id}/usage")
    public Map<String, Object> tenantUsage(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return tenantService.usage(id);
    }

    @PostMapping("/tenants/{id}/quota")
    public TenantEntity setQuota(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        int quota = Integer.parseInt(String.valueOf(body.getOrDefault("scanQuota", "1000")));
        return tenantService.setQuota(id, quota);
    }

    @PostMapping("/scans/{id}/fix-pr")
    public Map<String, Object> fixPr(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        var job = scanService.get(id)
                .filter(j -> scanService.visibleToTenant(j, AuthContext.tenantId()))
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        return fixPrService.createFixPr(job.getId(),
                String.valueOf(body.get("ownerRepo")),
                String.valueOf(body.getOrDefault("baseBranch", "main")),
                body);
    }

    @PostMapping("/tenants/{id}/billing/checkout")
    public Map<String, Object> checkout(@PathVariable UUID id, @RequestBody Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return billingService.createCheckoutSession(id,
                body.get("priceId"), body.get("successUrl"), body.get("cancelUrl"));
    }

    @GetMapping("/tenants/{id}/invoices")
    public List<InvoiceEntity> invoices(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return billingService.invoices(id);
    }

    @PostMapping("/billing/webhook")
    public Map<String, Object> billingWebhook(@RequestBody String payload,
                                              @org.springframework.web.bind.annotation.RequestHeader(value = "Stripe-Signature", required = false) String sig) {
        return billingService.handleWebhook(payload, sig);
    }

    @PostMapping("/findings/{id}/rotate")
    public Map<String, Object> rotateSecret(@PathVariable UUID id, @RequestBody Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return secretLifecycleService.rotate(id, body.get("provider"), body.get("secretPath"));
    }

    @PostMapping("/findings/{id}/revoke")
    public Map<String, Object> revokeSecret(@PathVariable UUID id, @RequestBody Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return secretLifecycleService.revoke(id, body.get("provider"), body.get("secretPath"));
    }

    @PostMapping("/findings/{id}/ticket")
    public Map<String, Object> createTicket(@PathVariable UUID id, @RequestBody(required = false) Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, String> b = body == null ? Map.of() : body;
        return ticketingService.createTicket(id,
                b.getOrDefault("provider", "local"),
                b.get("project"));
    }

    @GetMapping("/notifications/status")
    public Map<String, Object> notificationStatus() {
        return webhookService.status();
    }

    /** Settings-page-safe webhook config view — never returns the raw URL, only a masked host. */
    @GetMapping("/webhooks/config")
    public Map<String, Object> webhookConfig() {
        return webhookService.config();
    }

    @PostMapping("/webhooks/test")
    public Map<String, Object> webhookTest() {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> result = webhookService.test();
        auditService.record("WEBHOOK_TEST", AuthContext.subject(), "Webhook", "test",
                String.valueOf(result.getOrDefault("delivered", false)), AuthContext.tenantId());
        return result;
    }
}
