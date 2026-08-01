package com.vulnscan.engine.notify;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.NotificationChannelEntity;
import com.vulnscan.core.repository.NotificationChannelRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.webhook.WebhookService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wave 34 — multi-channel notifications (Slack / Teams / PagerDuty / generic) beyond single webhook URL.
 */
@Service
public class NotificationChannelService {

    private static final Logger log = LoggerFactory.getLogger(NotificationChannelService.class);

    private final NotificationChannelRepository repository;
    private final AuditService auditService;
    private final WebhookService webhookService;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public NotificationChannelService(NotificationChannelRepository repository,
                                      AuditService auditService,
                                      WebhookService webhookService) {
        this.repository = repository;
        this.auditService = auditService;
        this.webhookService = webhookService;
    }

    public List<Map<String, Object>> list(UUID tenantId) {
        List<NotificationChannelEntity> rows = tenantId == null
                ? repository.findAll()
                : repository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        return rows.stream().map(this::toView).toList();
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body, UUID tenantId, String actor) {
        String name = str(body, "name");
        String type = str(body, "type");
        if (type == null) type = str(body, "channelType");
        String url = str(body, "url");
        if (url == null) url = str(body, "targetUrl");
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name is required");
        if (url == null || url.isBlank()) throw new IllegalArgumentException("url is required");
        if (type == null || type.isBlank()) type = "generic";
        type = type.trim().toLowerCase(Locale.ROOT);
        if (!Set.of("slack", "teams", "pagerduty", "generic").contains(type)) {
            throw new IllegalArgumentException("type must be slack|teams|pagerduty|generic");
        }
        NotificationChannelEntity e = new NotificationChannelEntity();
        e.setId(UUID.randomUUID());
        e.setName(name.trim());
        e.setChannelType(type);
        e.setTargetUrl(url.trim());
        e.setEvents(str(body, "events") != null ? str(body, "events")
                : "scan.completed,digest.daily,digest.weekly,digest.sla,sla.breached");
        e.setSecretRef(str(body, "secretRef"));
        e.setEnabled(body == null || body.get("enabled") == null
                || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setTenantId(tenantId);
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        repository.save(e);
        auditService.record("NOTIFICATION_CHANNEL_CREATED", actor, "NotificationChannel",
                e.getId().toString(), e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Multi-channel notification — fans out beside env VULNSCAN_WEBHOOK_URL");
        return out;
    }

    @Transactional
    public Map<String, Object> delete(UUID id, String actor) {
        NotificationChannelEntity e = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Channel not found"));
        repository.delete(e);
        auditService.record("NOTIFICATION_CHANNEL_DELETED", actor, "NotificationChannel",
                id.toString(), e.getName(), e.getTenantId());
        return Map.of("deleted", true, "id", id.toString());
    }

    @Transactional
    public Map<String, Object> setEvents(UUID id, Map<String, Object> body) {
        NotificationChannelEntity e = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Channel not found"));
        String events = str(body, "events");
        if (events == null && body != null && body.get("events") instanceof List<?> list) {
            events = list.stream().map(String::valueOf).collect(Collectors.joining(","));
        }
        e.setEvents(events);
        e.setUpdatedAt(Instant.now());
        repository.save(e);
        return toView(e);
    }

    /** Fan-out an event payload to all enabled channels subscribed to the event. */
    public Map<String, Object> fanOut(String event, Map<String, Object> payload) {
        int sent = 0;
        int failed = 0;
        for (NotificationChannelEntity ch : repository.findByEnabledTrue()) {
            if (!subscribes(ch, event)) continue;
            try {
                deliver(ch, event, payload);
                sent++;
            } catch (Exception ex) {
                failed++;
                log.warn("notification channel {} failed: {}", ch.getId(), ex.getMessage());
            }
        }
        // Also hit legacy single webhook for daily digest style events
        if ("digest.daily".equals(event) || "digest.weekly".equals(event) || "digest.sla".equals(event)) {
            try {
                webhookService.notifyDailyDigest(payload);
            } catch (Exception ignored) {
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("event", event);
        out.put("sent", sent);
        out.put("failed", failed);
        return out;
    }

    public Map<String, Object> runDigest(String kind, Map<String, Object> digestBody) {
        String event = switch (kind == null ? "daily" : kind.toLowerCase(Locale.ROOT)) {
            case "weekly" -> "digest.weekly";
            case "sla" -> "digest.sla";
            case "ignore-expiry", "ignore_expiry", "ignores" -> "digest.ignore-expiry";
            default -> "digest.daily";
        };
        Map<String, Object> payload = new LinkedHashMap<>(digestBody == null ? Map.of() : digestBody);
        payload.putIfAbsent("kind", kind == null ? "daily" : kind);
        payload.putIfAbsent("generatedAt", Instant.now().toString());
        Map<String, Object> result = fanOut(event, payload);
        result.put("cue", "Wave 34/47 digest fan-out — daily|weekly|sla|ignore-expiry");
        return result;
    }

    private void deliver(NotificationChannelEntity ch, String event, Map<String, Object> payload) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("event", event);
        body.put("channel", ch.getChannelType());
        body.put("payload", payload);
        String json = objectMapper.writeValueAsString(formatForChannel(ch.getChannelType(), event, payload, body));
        HttpRequest req = HttpRequest.newBuilder(URI.create(ch.getTargetUrl()))
                .timeout(Duration.ofSeconds(10))
                .header("Content-Type", "application/json")
                .header("User-Agent", "vulnscan-notify/0.1")
                .POST(HttpRequest.BodyPublishers.ofString(json))
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            throw new IllegalStateException("HTTP " + resp.statusCode());
        }
    }

    private static Object formatForChannel(String type, String event, Map<String, Object> payload,
                                           Map<String, Object> generic) {
        return switch (type) {
            case "slack" -> Map.of("text", "VulnScan " + event + ": " + payload);
            case "teams" -> Map.of(
                    "@type", "MessageCard",
                    "@context", "https://schema.org/extensions",
                    "summary", "VulnScan " + event,
                    "text", String.valueOf(payload));
            case "pagerduty" -> Map.of(
                    "routing_key", "vulnscan",
                    "event_action", "trigger",
                    "payload", Map.of(
                            "summary", "VulnScan " + event,
                            "source", "vulnscan",
                            "severity", "warning",
                            "custom_details", payload));
            default -> generic;
        };
    }

    private static boolean subscribes(NotificationChannelEntity ch, String event) {
        if (ch.getEvents() == null || ch.getEvents().isBlank()) return true;
        return Arrays.stream(ch.getEvents().split(","))
                .map(String::trim)
                .anyMatch(e -> e.equalsIgnoreCase(event) || e.equals("*"));
    }

    private Map<String, Object> toView(NotificationChannelEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("type", e.getChannelType());
        m.put("url", maskUrl(e.getTargetUrl()));
        m.put("events", e.getEvents());
        m.put("enabled", e.isEnabled());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }

    private static String maskUrl(String url) {
        if (url == null) return null;
        try {
            URI u = URI.create(url);
            return (u.getScheme() == null ? "https" : u.getScheme()) + "://" + u.getHost() + "/***";
        } catch (Exception e) {
            return "***";
        }
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }
}
