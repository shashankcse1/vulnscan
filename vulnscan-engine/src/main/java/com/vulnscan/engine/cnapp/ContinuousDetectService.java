package com.vulnscan.engine.cnapp;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.webhook.WebhookService;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Wave 8 — continuous Detection→Path→Fix tick: rebuild daily digest, post webhook card,
 * refresh toxic scoreboard cues. Armed by {@code VULNSCAN_CONTINUOUS_DETECT=true}.
 */
@Service
public class ContinuousDetectService {

    private static final Logger log = LoggerFactory.getLogger(ContinuousDetectService.class);

    private final DailyDigestService dailyDigestService;
    private final DetectPathOpsService detectPathOpsService;
    private final WebhookService webhookService;
    private final AuditService auditService;
    private final AsmHistoryService asmHistoryService;
    private final LeadershipDepthService leadershipDepthService;
    private final AtomicBoolean armed = new AtomicBoolean(false);
    private final AtomicReference<Map<String, Object>> lastRun = new AtomicReference<>(Map.of());

    @Value("${vulnscan.continuous.detect:}")
    private String continuousDetectProperty = "";

    public ContinuousDetectService(DailyDigestService dailyDigestService,
                                   DetectPathOpsService detectPathOpsService,
                                   WebhookService webhookService,
                                   AuditService auditService,
                                   AsmHistoryService asmHistoryService,
                                   LeadershipDepthService leadershipDepthService) {
        this.dailyDigestService = dailyDigestService;
        this.detectPathOpsService = detectPathOpsService;
        this.webhookService = webhookService;
        this.auditService = auditService;
        this.asmHistoryService = asmHistoryService;
        this.leadershipDepthService = leadershipDepthService;
    }

    @PostConstruct
    public void bootstrap() {
        String v = firstNonBlank(continuousDetectProperty,
                System.getenv().getOrDefault("VULNSCAN_CONTINUOUS_DETECT", ""));
        if (v.isBlank() || "false".equalsIgnoreCase(v) || "0".equals(v)) {
            return;
        }
        armed.set(true);
        log.info("Continuous Detect armed (digest+toxic webhook tick; interval=vulnscan.continuous.detect-ms)");
    }

    /** Default 24h; override with {@code vulnscan.continuous.detect-ms}. */
    @Scheduled(fixedDelayString = "${vulnscan.continuous.detect-ms:86400000}")
    public void tick() {
        if (!armed.get()) return;
        runOnce(null);
    }

    /** Manual / API-triggered run (also used when continuous is armed). */
    public Map<String, Object> runOnce(java.util.UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        try {
            Map<String, Object> digest = dailyDigestService.daily(tenantId);
            Map<String, Object> toxic = detectPathOpsService.toxicScoreboard(10, tenantId);
            Map<String, Object> asmSnap = asmHistoryService.capture(tenantId);
            Map<String, Object> asmPrune = asmHistoryService.prune(null);
            Map<String, Object> leadershipSnap = leadershipDepthService.snapshotScorecard(tenantId);
            Map<String, Object> webhook = webhookService.notifyDailyDigest(digest);
            out.put("digest", Map.of(
                    "subject", digest.get("subject"),
                    "postureScore", digest.get("postureScore"),
                    "actions", digest.get("actions")));
            out.put("toxicCount", toxic.get("count"));
            out.put("kevPublicOrCritical", toxic.get("kevPublicOrCritical"));
            out.put("asmSnapshotRows", asmSnap.get("rows"));
            out.put("asmBatchId", asmSnap.get("batchId"));
            out.put("asmPruned", asmPrune == null ? 0 : asmPrune.getOrDefault("deleted", 0));
            out.put("leadershipComposite", leadershipSnap.get("compositeScore"));
            out.put("leadershipSnapshotId", leadershipSnap.get("snapshotId"));
            out.put("webhook", webhook);
            out.put("ok", true);
            out.put("at", java.time.Instant.now().toString());
            lastRun.set(out);
            auditService.record("DETECT_CONTINUOUS_TICK", "system", "Detect", "digest",
                    String.valueOf(digest.get("subject")));
            log.info("Continuous Detect tick completed (score={})", digest.get("postureScore"));
        } catch (Exception e) {
            out.put("ok", false);
            out.put("error", e.getMessage());
            out.put("at", java.time.Instant.now().toString());
            lastRun.set(out);
            log.warn("Continuous Detect tick failed: {}", e.getMessage());
            auditService.record("DETECT_CONTINUOUS_TICK_FAILED", "system", "Detect", "digest", e.getMessage());
        }
        return out;
    }

    public boolean isArmed() {
        return armed.get();
    }

    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("armed", armed.get());
        m.put("env", System.getenv().getOrDefault("VULNSCAN_CONTINUOUS_DETECT", ""));
        m.put("lastRun", lastRun.get());
        m.put("cue", "Set VULNSCAN_CONTINUOUS_DETECT=true to post daily digest webhook cards");
        return m;
    }

    void armForTests() {
        armed.set(true);
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) return a.trim();
        if (b != null && !b.isBlank()) return b.trim();
        return "";
    }
}
