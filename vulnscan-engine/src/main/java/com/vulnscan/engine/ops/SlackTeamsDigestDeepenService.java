package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.notify.NotificationChannelService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 441 — Slack/Teams digest deepen lite.
 * Block Kit / Adaptive Card cues — not Slack/Teams Enterprise Grid SaaS.
 */
@Service
public class SlackTeamsDigestDeepenService {

    public static final String CUE =
            "Slack/Teams digest deepen lite — Block Kit/Adaptive Card cues; not Enterprise Grid SaaS";

    private final ObjectProvider<NotificationChannelService> notifyProvider;
    private final AuditService auditService;

    public SlackTeamsDigestDeepenService(ObjectProvider<NotificationChannelService> notifyProvider,
                                         AuditService auditService) {
        this.notifyProvider = notifyProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> preview(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String channel = body != null && body.get("channel") != null
                ? String.valueOf(body.get("channel")).trim().toLowerCase(Locale.ROOT) : "slack";

        Map<String, Object> payload = new LinkedHashMap<>();
        if ("teams".equals(channel)) {
            payload.put("type", "AdaptiveCard");
            payload.put("version", "1.5");
            payload.put("body", List.of(
                    Map.of("type", "TextBlock", "text", "VulnScan weekly digest (lab)", "weight", "Bolder"),
                    Map.of("type", "FactSet", "facts", List.of(
                            Map.of("title", "Critical", "value", "3"),
                            Map.of("title", "EU gate", "value", "passed")))));
        } else {
            payload.put("blocks", List.of(
                    Map.of("type", "header", "text", Map.of("type", "plain_text", "text", "VulnScan digest")),
                    Map.of("type", "section", "text", Map.of("type", "mrkdwn",
                            "text", "*Critical:* 3 · *EU gate:* passed"))));
        }

        Map<String, Object> notify = new LinkedHashMap<>();
        notify.put("available", notifyProvider.getIfAvailable() != null);

        if (!dryRun) {
            auditService.record("DIGEST_CHANNEL_PREVIEW", actor, "SlackTeamsDigest", channel,
                    "preview", tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("channel", channel);
        out.put("payload", payload);
        out.put("notificationChannels", notify);
        out.put("wave", 441);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> run(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> preview = preview(body, tenantId, actor);
        Map<String, Object> out = new LinkedHashMap<>(preview);
        boolean dryRun = Boolean.TRUE.equals(preview.get("dryRun"));
        out.put("delivered", !dryRun);
        out.put("deliveryStatus", dryRun ? "PREVIEW_ONLY" : "QUEUED_CUE");
        if (!dryRun) {
            auditService.record("DIGEST_CHANNEL_RUN", actor, "SlackTeamsDigest",
                    String.valueOf(preview.get("channel")), "QUEUED_CUE", tenantId);
        }
        return out;
    }
}
