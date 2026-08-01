package com.vulnscan.engine.webhook;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.engine.config.VulnScanProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;

@Service
public class WebhookService {
    private static final Logger log = LoggerFactory.getLogger(WebhookService.class);
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final ObjectMapper mapper = new ObjectMapper();
    private final VulnScanProperties properties;
    private final AtomicReference<Map<String, Object>> lastDelivery = new AtomicReference<>(Map.of());

    public WebhookService(VulnScanProperties properties) {
        this.properties = properties;
    }

    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<>();
        String url = resolveUrl();
        m.put("configured", !url.isBlank());
        m.put("format", resolveFormat());
        m.put("urlSet", !url.isBlank());
        m.put("hmacEnabled", !resolveSecret().isBlank());
        m.put("maxRetries", resolveMaxRetries());
        m.put("events", java.util.List.of(
                "scan.completed", "sla.breached", "finding.accepted", "digest.daily", "webhook.test"));
        m.put("lastDelivery", lastDelivery.get());
        return m;
    }

    /**
     * Settings-page-safe config view: reports whether a webhook URL is configured and its
     * delivery format, but never the raw URL — only a masked host so operators can sanity-check
     * which endpoint is armed without exposing a potentially sensitive webhook secret path.
     */
    public Map<String, Object> config() {
        Map<String, Object> m = new LinkedHashMap<>();
        String url = resolveUrl();
        boolean configured = !url.isBlank();
        m.put("urlConfigured", configured);
        m.put("format", resolveFormat());
        m.put("maskedHost", configured ? maskHost(url) : null);
        m.put("source", System.getenv().containsKey("VULNSCAN_WEBHOOK_URL") ? "env" : "properties");
        m.put("hmacEnabled", !resolveSecret().isBlank());
        m.put("maxRetries", resolveMaxRetries());
        m.put("lastDelivery", lastDelivery.get());
        m.put("cue", "Wave 33 — outbound HMAC X-VulnScan-Signature + retries");
        return m;
    }

    private static String maskHost(String url) {
        try {
            URI uri = URI.create(url);
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                return "configured";
            }
            return (uri.getScheme() == null ? "https" : uri.getScheme()) + "://" + host;
        } catch (Exception e) {
            return "configured";
        }
    }

    public void notifyScanCompleted(ScanJobEntity job, int findingCount) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("event", "scan.completed");
        payload.put("scanId", job.getId().toString());
        payload.put("status", job.getStatus().name());
        payload.put("targetType", job.getTargetType().name());
        payload.put("target", job.getTarget());
        payload.put("findingCount", findingCount);
        payload.put("enginesUsed", String.valueOf(job.getEnginesUsed()));
        deliverAsync(payload, String.format(
                "VulnScan *%s* `%s` finished with *%d* findings (%s)\nTarget: `%s`",
                job.getTargetType(),
                job.getStatus(),
                findingCount,
                job.getId().toString().substring(0, 8),
                truncate(job.getTarget(), 120)));
    }

    public void notifySlaBreached(String findingId, String title, String severity, String fingerprint) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("event", "sla.breached");
        payload.put("findingId", findingId);
        payload.put("title", title);
        payload.put("severity", severity);
        payload.put("fingerprint", fingerprint);
        payload.put("at", Instant.now().toString());
        deliverAsync(payload, String.format("VulnScan *SLA breached* `%s` %s — %s",
                severity == null ? "?" : severity, truncate(title, 80),
                findingId == null ? "" : findingId.substring(0, Math.min(8, findingId.length()))));
    }

    public void notifyFindingAccepted(String fingerprint, String reasonCode, String ticket, String createdBy) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("event", "finding.accepted");
        payload.put("fingerprint", fingerprint);
        payload.put("reasonCode", reasonCode);
        payload.put("ticket", ticket);
        payload.put("createdBy", createdBy);
        payload.put("at", Instant.now().toString());
        deliverAsync(payload, String.format("VulnScan *risk accepted* `%s` ticket=%s fp=`%s`",
                reasonCode, ticket == null ? "—" : ticket, truncate(fingerprint, 48)));
    }

    /** Wave 40 — exception/waiver expired. */
    public void notifyExceptionExpired(String suppressionId, String fingerprint, String reasonCode, String expiresOn) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("event", "exception.expired");
        payload.put("suppressionId", suppressionId);
        payload.put("fingerprint", fingerprint);
        payload.put("reasonCode", reasonCode);
        payload.put("expiresOn", expiresOn);
        payload.put("at", Instant.now().toString());
        deliverAsync(payload, String.format("VulnScan *exception expired* `%s` fp=`%s`",
                reasonCode == null ? "?" : reasonCode, truncate(fingerprint, 48)));
    }

    /** Wave 8 — CISO daily digest card (Slack/generic). */
    public Map<String, Object> notifyDailyDigest(Map<String, Object> digest) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("event", "digest.daily");
        payload.put("at", Instant.now().toString());
        if (digest != null) {
            payload.put("subject", digest.get("subject"));
            payload.put("postureScore", digest.get("postureScore"));
            payload.put("grade", digest.get("grade"));
            payload.put("headlines", digest.get("headlines"));
            payload.put("actions", digest.get("actions"));
            payload.put("date", digest.get("date"));
        }
        String subject = digest == null || digest.get("subject") == null
                ? "VulnScan daily digest"
                : String.valueOf(digest.get("subject"));
        StringBuilder slack = new StringBuilder("*").append(subject).append("*\n");
        if (digest != null && digest.get("actions") instanceof java.util.List<?> actions) {
            int i = 1;
            for (Object a : actions) {
                if (i > 5) break;
                slack.append(i++).append(". ").append(a).append('\n');
            }
        }
        Map<String, Object> delivery = deliverSync(payload, slack.toString().trim());
        Map<String, Object> result = new LinkedHashMap<>();
        String url = resolveUrl();
        result.put("configured", !url.isBlank());
        result.put("delivered", Boolean.TRUE.equals(delivery.get("delivered")));
        result.put("event", "digest.daily");
        result.put("format", resolveFormat());
        result.put("hmac", delivery.get("hmac"));
        result.put("attempts", delivery.get("attempts"));
        return result;
    }

    /** Synchronous test ping for Settings UI / ops. */
    public Map<String, Object> test() {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("event", "webhook.test");
        payload.put("at", Instant.now().toString());
        payload.put("message", "VulnScan webhook test");
        String url = resolveUrl();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("configured", !url.isBlank());
        result.put("format", resolveFormat());
        result.put("hmacEnabled", !resolveSecret().isBlank());
        if (url.isBlank()) {
            result.put("delivered", false);
            result.put("error", "VULNSCAN_WEBHOOK_URL / vulnscan.webhook.url not set");
            return result;
        }
        Map<String, Object> delivery = deliverSync(payload, "VulnScan webhook test OK");
        result.putAll(delivery);
        return result;
    }

    private void deliverAsync(Map<String, Object> payload, String slackText) {
        if (resolveUrl().isBlank()) return;
        CompletableFuture.runAsync(() -> deliverSync(payload, slackText));
    }

    private Map<String, Object> deliverSync(Map<String, Object> payload, String slackText) {
        Map<String, Object> result = new LinkedHashMap<>();
        String url = resolveUrl();
        if (url.isBlank()) {
            result.put("delivered", false);
            result.put("error", "not configured");
            return result;
        }
        try {
            String format = resolveFormat();
            String body = "slack".equalsIgnoreCase(format)
                    ? mapper.writeValueAsString(Map.of(
                    "text", slackText,
                    "blocks", java.util.List.of(
                            Map.of("type", "section", "text", Map.of("type", "mrkdwn", "text", slackText))
                    )))
                    : mapper.writeValueAsString(payload);
            String secret = resolveSecret();
            String timestamp = String.valueOf(Instant.now().getEpochSecond());
            String signature = secret.isBlank() ? null : sign(secret, timestamp, body);
            int max = resolveMaxRetries();
            long backoff = resolveBackoff();
            Exception lastError = null;
            for (int attempt = 1; attempt <= max; attempt++) {
                try {
                    HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                            .timeout(Duration.ofSeconds(8))
                            .header("Content-Type", "application/json")
                            .header("X-VulnScan-Timestamp", timestamp);
                    if (signature != null) {
                        b.header("X-VulnScan-Signature", "sha256=" + signature);
                    }
                    HttpRequest req = b.POST(HttpRequest.BodyPublishers.ofString(body)).build();
                    HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
                    boolean ok = resp.statusCode() >= 200 && resp.statusCode() < 300;
                    result.put("delivered", ok);
                    result.put("statusCode", resp.statusCode());
                    result.put("attempts", attempt);
                    result.put("hmac", signature != null);
                    result.put("at", Instant.now().toString());
                    lastDelivery.set(Map.copyOf(result));
                    if (ok) return result;
                    lastError = new IllegalStateException("HTTP " + resp.statusCode());
                } catch (Exception e) {
                    lastError = e;
                    result.put("delivered", false);
                    result.put("error", e.getMessage());
                    result.put("attempts", attempt);
                    result.put("hmac", signature != null);
                    result.put("at", Instant.now().toString());
                    lastDelivery.set(Map.copyOf(result));
                }
                if (attempt < max && backoff > 0) {
                    try {
                        Thread.sleep(backoff * attempt);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
            if (lastError != null) {
                log.warn("Webhook failed after {} attempts: {}", max, lastError.getMessage());
            }
            return result;
        } catch (Exception e) {
            log.warn("Webhook serialize failed: {}", e.getMessage());
            result.put("delivered", false);
            result.put("error", e.getMessage());
            lastDelivery.set(Map.copyOf(result));
            return result;
        }
    }

    static String sign(String secret, String timestamp, String body) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] dig = mac.doFinal((timestamp + "." + body).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(dig);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC unavailable", e);
        }
    }

    private String resolveUrl() {
        String env = System.getenv().getOrDefault("VULNSCAN_WEBHOOK_URL", "");
        if (!env.isBlank()) return env;
        return properties.getWebhook() == null ? "" : nullToEmpty(properties.getWebhook().getUrl());
    }

    private String resolveFormat() {
        String env = System.getenv().getOrDefault("VULNSCAN_WEBHOOK_FORMAT", "");
        if (!env.isBlank()) return env;
        String fmt = properties.getWebhook() == null ? "generic" : properties.getWebhook().getFormat();
        return fmt == null || fmt.isBlank() ? "generic" : fmt;
    }

    private String resolveSecret() {
        String env = System.getenv().getOrDefault("VULNSCAN_WEBHOOK_SECRET", "");
        if (!env.isBlank()) return env.trim();
        return properties.getWebhook() == null ? "" : nullToEmpty(properties.getWebhook().getSecret());
    }

    private int resolveMaxRetries() {
        return properties.getWebhook() == null ? 3 : properties.getWebhook().getMaxRetries();
    }

    private long resolveBackoff() {
        return properties.getWebhook() == null ? 500L : properties.getWebhook().getRetryBackoffMs();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String truncate(String s, int n) {
        if (s == null) return "";
        return s.length() <= n ? s : s.substring(0, n) + "…";
    }
}
