package com.vulnscan.engine.registry;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RegistryProjectEntity;
import com.vulnscan.core.entity.RegistryProjectWebhookEntity;
import com.vulnscan.core.repository.RegistryProjectRepository;
import com.vulnscan.core.repository.RegistryProjectWebhookRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.service.ScanService;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 64 — Harbor project webhooks (IMAGE SCAN COMPLETED / high CVE lite).
 * Docs: goharbor.io configure-webhooks.
 */
@Service
public class RegistryProjectWebhookService {

    private static final String DEFAULT_EVENTS = "registry.scan.completed,registry.cve.high";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final RegistryProjectWebhookRepository webhookRepository;
    private final RegistryProjectRepository projectRepository;
    private final ScanService scanService;
    private final RegistryCveAllowlistService allowlistService;
    private final AuditService auditService;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public RegistryProjectWebhookService(RegistryProjectWebhookRepository webhookRepository,
                                         RegistryProjectRepository projectRepository,
                                         ScanService scanService,
                                         @Lazy RegistryCveAllowlistService allowlistService,
                                         AuditService auditService) {
        this.webhookRepository = webhookRepository;
        this.projectRepository = projectRepository;
        this.scanService = scanService;
        this.allowlistService = allowlistService;
        this.auditService = auditService;
    }

    public Map<String, Object> list(UUID projectId) {
        requireProject(projectId);
        List<Map<String, Object>> items = webhookRepository.findByProjectIdOrderByCreatedAtDesc(projectId).stream()
                .map(this::toView).toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectId", projectId.toString());
        out.put("count", items.size());
        out.put("items", items);
        out.put("supportedEvents", List.of("registry.scan.completed", "registry.cve.high", "webhook.test"));
        out.put("cue", "Harbor project webhooks — HTTP POST on scan/high-CVE");
        return out;
    }

    public Map<String, Object> get(UUID projectId, UUID webhookId) {
        return toView(requireWebhook(projectId, webhookId));
    }

    @Transactional
    public Map<String, Object> create(UUID projectId, Map<String, Object> body, String actor, UUID tenantId) {
        requireProject(projectId);
        String name = str(body, "name");
        String url = str(body, "targetUrl");
        if (url == null) url = str(body, "url");
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name is required");
        if (url == null || url.isBlank()) throw new IllegalArgumentException("targetUrl is required");
        RegistryProjectWebhookEntity e = new RegistryProjectWebhookEntity();
        e.setId(UUID.randomUUID());
        e.setProjectId(projectId);
        e.setName(name.trim());
        e.setTargetUrl(url.trim());
        e.setEvents(str(body, "events") == null ? DEFAULT_EVENTS : str(body, "events"));
        e.setSecret(str(body, "secret"));
        e.setEnabled(body == null || body.get("enabled") == null
                || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setMinSeverity(normalizeSeverity(str(body, "minSeverity")));
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        e.setCreatedBy(actor);
        e.setTenantId(tenantId);
        webhookRepository.save(e);
        auditService.record("REGISTRY_WEBHOOK_CREATED", actor, "RegistryProject",
                projectId.toString(), e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Harbor project webhook created");
        return out;
    }

    @Transactional
    public Map<String, Object> update(UUID projectId, UUID webhookId, Map<String, Object> body,
                                      String actor, UUID tenantId) {
        RegistryProjectWebhookEntity e = requireWebhook(projectId, webhookId);
        if (body != null) {
            if (body.get("name") != null) e.setName(String.valueOf(body.get("name")).trim());
            if (body.get("targetUrl") != null) e.setTargetUrl(String.valueOf(body.get("targetUrl")).trim());
            if (body.get("url") != null) e.setTargetUrl(String.valueOf(body.get("url")).trim());
            if (body.get("events") != null) e.setEvents(String.valueOf(body.get("events")));
            if (body.get("secret") != null) e.setSecret(String.valueOf(body.get("secret")));
            if (body.get("enabled") != null) {
                e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
            }
            if (body.get("minSeverity") != null) {
                e.setMinSeverity(normalizeSeverity(String.valueOf(body.get("minSeverity"))));
            }
        }
        e.setUpdatedAt(Instant.now());
        webhookRepository.save(e);
        auditService.record("REGISTRY_WEBHOOK_UPDATED", actor, "RegistryWebhook",
                webhookId.toString(), e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Harbor project webhook updated");
        return out;
    }

    @Transactional
    public Map<String, Object> delete(UUID projectId, UUID webhookId, String actor, UUID tenantId) {
        RegistryProjectWebhookEntity e = requireWebhook(projectId, webhookId);
        webhookRepository.delete(e);
        auditService.record("REGISTRY_WEBHOOK_DELETED", actor, "RegistryWebhook",
                webhookId.toString(), e.getName(), tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("deleted", true);
        out.put("webhookId", webhookId.toString());
        out.put("remaining", webhookRepository.countByProjectId(projectId));
        out.put("cue", "Harbor project webhook deleted");
        return out;
    }

    @Transactional
    public Map<String, Object> test(UUID projectId, UUID webhookId, Map<String, Object> body) {
        RegistryProjectWebhookEntity e = requireWebhook(projectId, webhookId);
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("event", "webhook.test");
        payload.put("projectId", projectId.toString());
        payload.put("webhookId", webhookId.toString());
        payload.put("at", Instant.now().toString());
        payload.put("message", "VulnScan Harbor project webhook test");
        Map<String, Object> delivery = dryRun
                ? Map.of("delivered", false, "dryRun", true, "wouldDeliverTo", maskUrl(e.getTargetUrl()))
                : deliver(e, payload);
        if (!dryRun) {
            e.setLastDeliveryAt(Instant.now());
            e.setLastStatus(Boolean.TRUE.equals(delivery.get("delivered")) ? "OK" : "FAILED");
            e.setUpdatedAt(Instant.now());
            webhookRepository.save(e);
        }
        Map<String, Object> out = new LinkedHashMap<>(toView(e));
        out.put("dryRun", dryRun);
        out.put("delivery", delivery);
        out.put("cue", dryRun
                ? "Webhook test dry-run — set dryRun:false to POST"
                : "Webhook test delivered");
        return out;
    }

    /**
     * Fan-out registry.scan.completed (+ registry.cve.high when threshold met).
     * Called after Harbor-lite project scan; dryRun default for lab.
     */
    @Transactional
    public Map<String, Object> notifyScan(UUID projectId, Map<String, Object> body) {
        RegistryProjectEntity p = requireProject(projectId);
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        UUID scanId = p.getLastScanId();
        if (body != null && body.get("scanId") != null) {
            try {
                scanId = UUID.fromString(String.valueOf(body.get("scanId")));
            } catch (Exception ignored) {
            }
        }
        List<FindingEntity> findings = scanId == null ? List.of() : scanService.findings(scanId);
        Set<String> allowed = allowlistService.activeCveIds(projectId);
        int open = 0, high = 0, critical = 0, allowlisted = 0;
        for (FindingEntity f : findings) {
            if (f.getStatus() == FindingStatus.FIXED) continue;
            String cve = f.getCveId() == null ? "" : f.getCveId().trim().toUpperCase(Locale.ROOT);
            if (!cve.isBlank() && allowed.contains(cve)) {
                allowlisted++;
                continue;
            }
            open++;
            if (f.getSeverity() == Severity.CRITICAL) critical++;
            else if (f.getSeverity() == Severity.HIGH) high++;
        }

        Map<String, Object> scanPayload = new LinkedHashMap<>();
        scanPayload.put("event", "registry.scan.completed");
        scanPayload.put("type", "IMAGE SCAN COMPLETED");
        scanPayload.put("projectId", projectId.toString());
        scanPayload.put("projectName", p.getName());
        scanPayload.put("scanId", scanId == null ? null : scanId.toString());
        scanPayload.put("findingCount", findings.size());
        scanPayload.put("open", open);
        scanPayload.put("allowlisted", allowlisted);
        scanPayload.put("critical", critical);
        scanPayload.put("high", high);
        scanPayload.put("at", Instant.now().toString());

        Map<String, Object> highPayload = new LinkedHashMap<>(scanPayload);
        highPayload.put("event", "registry.cve.high");
        highPayload.put("type", "HIGH_CVE");
        highPayload.put("thresholdMet", critical + high > 0);

        List<Map<String, Object>> deliveries = new ArrayList<>();
        for (RegistryProjectWebhookEntity wh : webhookRepository.findByProjectIdOrderByCreatedAtDesc(projectId)) {
            if (!wh.isEnabled()) continue;
            for (String event : List.of("registry.scan.completed", "registry.cve.high")) {
                if (!subscribes(wh, event)) continue;
                if ("registry.cve.high".equals(event) && !meetsMinSeverity(wh, critical, high)) continue;
                Map<String, Object> payload = "registry.cve.high".equals(event) ? highPayload : scanPayload;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("webhookId", wh.getId().toString());
                row.put("name", wh.getName());
                row.put("event", event);
                if (dryRun) {
                    row.put("dryRun", true);
                    row.put("wouldDeliverTo", maskUrl(wh.getTargetUrl()));
                    row.put("delivered", false);
                } else {
                    Map<String, Object> d = deliver(wh, payload);
                    row.putAll(d);
                    wh.setLastDeliveryAt(Instant.now());
                    wh.setLastStatus(Boolean.TRUE.equals(d.get("delivered")) ? "OK" : "FAILED");
                    wh.setUpdatedAt(Instant.now());
                    webhookRepository.save(wh);
                }
                deliveries.add(row);
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectId", projectId.toString());
        out.put("scanId", scanId == null ? null : scanId.toString());
        out.put("dryRun", dryRun);
        out.put("open", open);
        out.put("critical", critical);
        out.put("high", high);
        out.put("allowlisted", allowlisted);
        out.put("delivered", deliveries.stream().filter(d -> Boolean.TRUE.equals(d.get("delivered"))).count());
        out.put("deliveries", deliveries);
        out.put("cue", dryRun
                ? "Notify dry-run — set dryRun:false to POST project webhooks"
                : "Harbor project webhooks notified");
        return out;
    }

    private Map<String, Object> deliver(RegistryProjectWebhookEntity e, Map<String, Object> payload) {
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            String body = MAPPER.writeValueAsString(payload);
            String timestamp = String.valueOf(Instant.now().getEpochSecond());
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(e.getTargetUrl()))
                    .timeout(Duration.ofSeconds(8))
                    .header("Content-Type", "application/json")
                    .header("X-VulnScan-Timestamp", timestamp)
                    .header("User-Agent", "vulnscan-harbor-webhook");
            if (e.getSecret() != null && !e.getSecret().isBlank()) {
                b.header("X-VulnScan-Signature", "sha256=" + sign(e.getSecret(), timestamp, body));
            }
            HttpResponse<String> resp = http.send(b.POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                    HttpResponse.BodyHandlers.ofString());
            boolean ok = resp.statusCode() >= 200 && resp.statusCode() < 300;
            result.put("delivered", ok);
            result.put("statusCode", resp.statusCode());
        } catch (Exception ex) {
            result.put("delivered", false);
            result.put("error", ex.getMessage());
        }
        result.put("at", Instant.now().toString());
        return result;
    }

    private static boolean subscribes(RegistryProjectWebhookEntity e, String event) {
        String events = e.getEvents() == null || e.getEvents().isBlank() ? DEFAULT_EVENTS : e.getEvents();
        for (String part : events.split(",")) {
            if (event.equalsIgnoreCase(part.trim())) return true;
        }
        return false;
    }

    private static boolean meetsMinSeverity(RegistryProjectWebhookEntity e, int critical, int high) {
        String min = e.getMinSeverity() == null ? "HIGH" : e.getMinSeverity().toUpperCase(Locale.ROOT);
        return switch (min) {
            case "CRITICAL" -> critical > 0;
            case "MEDIUM", "LOW", "INFO" -> critical + high > 0; // still fire on high+ for lite
            default -> critical + high > 0;
        };
    }

    private RegistryProjectEntity requireProject(UUID projectId) {
        return projectRepository.findById(projectId)
                .orElseThrow(() -> new IllegalArgumentException("Registry project not found"));
    }

    private RegistryProjectWebhookEntity requireWebhook(UUID projectId, UUID webhookId) {
        return webhookRepository.findByIdAndProjectId(webhookId, projectId)
                .orElseThrow(() -> new IllegalArgumentException("Webhook not found"));
    }

    private Map<String, Object> toView(RegistryProjectWebhookEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("projectId", e.getProjectId().toString());
        m.put("name", e.getName());
        m.put("targetUrl", maskUrl(e.getTargetUrl()));
        m.put("targetUrlConfigured", e.getTargetUrl() != null && !e.getTargetUrl().isBlank());
        m.put("events", e.getEvents());
        m.put("secretConfigured", e.getSecret() != null && !e.getSecret().isBlank());
        m.put("enabled", e.isEnabled());
        m.put("minSeverity", e.getMinSeverity());
        m.put("lastDeliveryAt", e.getLastDeliveryAt() == null ? null : e.getLastDeliveryAt().toString());
        m.put("lastStatus", e.getLastStatus());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        m.put("createdBy", e.getCreatedBy());
        return m;
    }

    private static String maskUrl(String url) {
        if (url == null || url.isBlank()) return null;
        try {
            URI uri = URI.create(url);
            String host = uri.getHost() == null ? "configured" : uri.getHost();
            return (uri.getScheme() == null ? "https" : uri.getScheme()) + "://" + host + "/**";
        } catch (Exception e) {
            return "configured";
        }
    }

    private static String normalizeSeverity(String raw) {
        if (raw == null || raw.isBlank()) return "HIGH";
        return raw.trim().toUpperCase(Locale.ROOT);
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static String sign(String secret, String timestamp, String body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] dig = mac.doFinal((timestamp + "." + body).getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(dig);
    }
}
