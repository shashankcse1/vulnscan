package com.vulnscan.engine.notify;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.CraSupportWatchDigestDeepenService;
import com.vulnscan.engine.compliance.EuCounselPackService;
import com.vulnscan.engine.compliance.EuGoldenPathService;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.DayOfWeek;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Wave 39/229 — scheduled multi-channel digests (daily/weekly/sla) + EU week-ops cue.
 * Armed by {@code VULNSCAN_CONTINUOUS_DIGESTS=true}.
 */
@Service
public class ContinuousDigestService {

    private static final Logger log = LoggerFactory.getLogger(ContinuousDigestService.class);

    private final NotificationChannelService notificationChannelService;
    private final AuditService auditService;
    private final CraSupportWatchDigestDeepenService supportWatchDigestDeepenService;
    private final ObjectProvider<EuGoldenPathService> euPathProvider;
    private final ObjectProvider<EuCounselPackService> counselPackProvider;
    private final AtomicBoolean armed = new AtomicBoolean(false);
    private final AtomicReference<Map<String, Object>> lastRun = new AtomicReference<>(Map.of());

    @Value("${vulnscan.continuous.digests:}")
    private String continuousProperty = "";

    public ContinuousDigestService(NotificationChannelService notificationChannelService,
                                   AuditService auditService,
                                   CraSupportWatchDigestDeepenService supportWatchDigestDeepenService,
                                   ObjectProvider<EuGoldenPathService> euPathProvider,
                                   ObjectProvider<EuCounselPackService> counselPackProvider) {
        this.notificationChannelService = notificationChannelService;
        this.auditService = auditService;
        this.supportWatchDigestDeepenService = supportWatchDigestDeepenService;
        this.euPathProvider = euPathProvider;
        this.counselPackProvider = counselPackProvider;
    }

    @PostConstruct
    public void bootstrap() {
        String v = firstNonBlank(continuousProperty,
                System.getenv().getOrDefault("VULNSCAN_CONTINUOUS_DIGESTS", ""));
        if (v.isBlank() || "false".equalsIgnoreCase(v) || "0".equals(v)) return;
        armed.set(true);
        log.info("Continuous digests armed (interval=vulnscan.continuous.digests-ms)");
    }

    @Scheduled(fixedDelayString = "${vulnscan.continuous.digests-ms:3600000}")
    public void tick() {
        if (!armed.get()) return;
        ZonedDateTime now = ZonedDateTime.now(ZoneOffset.UTC);
        // Hourly poll: daily at 08:00 UTC, weekly Monday 08:00, SLA every 6h
        if (now.getHour() == 8 && now.getMinute() < 60) {
            runKind("daily");
            if (now.getDayOfWeek() == DayOfWeek.MONDAY) runKind("weekly");
        }
        if (now.getHour() % 6 == 0) runKind("sla");
    }

    public Map<String, Object> runKind(String kind) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("title", "VulnScan " + kind + " digest");
        body.put("scheduled", true);
        Map<String, Object> result = notificationChannelService.runDigest(kind, body);
        Map<String, Object> out = new LinkedHashMap<>(result);
        out.put("kind", kind);
        out.put("at", Instant.now().toString());
        if ("daily".equals(kind) || "weekly".equals(kind)) {
            try {
                Map<String, Object> supportCue = supportWatchDigestDeepenService.scheduleDigestCue(
                        kind, null, "system");
                out.put("supportWatchDigest", Map.of(
                        "openCount", supportCue.getOrDefault("openCount", 0),
                        "sent", supportCue.getOrDefault("sent", 0),
                        "scheduleEvent", CraSupportWatchDigestDeepenService.DIGEST_EVENT));
            } catch (Exception ex) {
                log.warn("CRA support-watch schedule digest cue failed: {}", ex.getMessage());
            }
        }
        if ("weekly".equals(kind)) {
            EuGoldenPathService euPath = euPathProvider.getIfAvailable();
            if (euPath != null) {
                try {
                    Map<String, Object> euDigest = euPath.weeklyDigest(
                            Map.of("dryRun", false), null, "system");
                    @SuppressWarnings("unchecked")
                    Map<String, Object> open = euDigest.get("openCounts") instanceof Map<?, ?> m
                            ? (Map<String, Object>) m : Map.of();
                    Map<String, Object> euWeek = new LinkedHashMap<>();
                    euWeek.put("wave", euDigest.getOrDefault("wave", 274));
                    euWeek.put("totalOpen", open.getOrDefault("totalOpen", 0));
                    euWeek.put("isolationDrillOpen", open.getOrDefault("isolationDrillOpen", 0));
                    euWeek.put("isolationDrillAgeHours", open.getOrDefault("isolationDrillAgeHours", -1));
                    euWeek.put("acceptanceOpen", open.getOrDefault("acceptanceOpen", 0));
                    euWeek.put("acceptanceAgeHours", open.getOrDefault("acceptanceAgeHours", -1));
                    euWeek.put("qesReturnOpen", open.getOrDefault("qesReturnOpen", 0));
                    euWeek.put("evaluatorShareOpen", open.getOrDefault("evaluatorShareOpen", 0));
                    euWeek.put("evaluatorShareAgeHours", open.getOrDefault("evaluatorShareAgeHours", -1));
                    Object hint = euDigest.get("weekOpsCloseHint");
                    euWeek.put("weekOpsCloseHint", hint != null
                            ? hint
                            : "POST /api/v1/compliance/eu/path/week-ops-close");
                    out.put("euWeekOps", euWeek);

                    Object sarifSum = euDigest.get("sarifMergeSummary");
                    if (sarifSum instanceof Map<?, ?> sm) {
                        Map<String, Object> sarifOut = new LinkedHashMap<>();
                        sarifOut.put("itemCount", sm.get("itemCount") != null ? sm.get("itemCount") : 0);
                        sarifOut.put("taggedCount", sm.get("taggedCount") != null ? sm.get("taggedCount") : 0);
                        sarifOut.put("wave", sm.get("wave") != null ? sm.get("wave") : 313);
                        out.put("sarifMergeSummary", sarifOut);
                    }
                    Object gateSum = euDigest.get("euEvidenceGateSummary");
                    if (gateSum instanceof Map<?, ?> gs) {
                        Map<String, Object> gateOut = new LinkedHashMap<>();
                        gateOut.put("passed", gs.get("passed") != null ? gs.get("passed") : false);
                        gateOut.put("gapCount", gs.get("gapCount") != null ? gs.get("gapCount") : 0);
                        gateOut.put("wave", gs.get("wave") != null ? gs.get("wave") : 313);
                        out.put("euEvidenceGateSummary", gateOut);
                    }

                    // Wave 291 — week-ops close preview + counsel gap digest (always dry-run preview)
                    try {
                        Map<String, Object> closePreview = euPath.weekOpsClose(
                                Map.of("dryRun", true, "role", "manufacturer"), null, "system");
                        Map<String, Object> preview = new LinkedHashMap<>();
                        preview.put("pass", closePreview.get("pass"));
                        preview.put("wave", closePreview.getOrDefault("wave", 266));
                        preview.put("skipAcceptance", closePreview.get("skipAcceptance"));
                        preview.put("dryRun", true);
                        preview.put("cue", "SCHEDULED_WEEK_OPS_LITE");
                        out.put("weekOpsClosePreview", preview);
                    } catch (Exception ex2) {
                        log.warn("Week-ops close preview failed: {}", ex2.getMessage());
                    }

                    EuCounselPackService counsel = counselPackProvider.getIfAvailable();
                    if (counsel != null) {
                        try {
                            Map<String, Object> brief = counsel.gapBrief(null, "en");
                            out.put("counselGapBrief", Map.of(
                                    "gapCount", brief.getOrDefault("gapCount", 0),
                                    "wave", brief.getOrDefault("wave", 282),
                                    "cue", "SCHEDULED_WEEK_OPS_LITE"));
                        } catch (Exception ex3) {
                            log.warn("Counsel gap brief digest cue failed: {}", ex3.getMessage());
                        }
                    }
                } catch (Exception ex) {
                    log.warn("EU week-ops continuous digest cue failed: {}", ex.getMessage());
                }
            }
        }
        lastRun.set(out);
        auditService.record("DIGEST_SCHEDULED", "system", "Digest", kind,
                String.valueOf(result.getOrDefault("sent", 0)), null);
        return out;
    }

    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("armed", armed.get());
        m.put("env", System.getenv().getOrDefault("VULNSCAN_CONTINUOUS_DIGESTS", ""));
        m.put("lastRun", lastRun.get());
        m.put("cue", "Set VULNSCAN_CONTINUOUS_DIGESTS=true to schedule channel digests");
        return m;
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) return a.trim();
        if (b != null && !b.isBlank()) return b.trim();
        return "";
    }
}
