package com.vulnscan.engine.notify;

import com.vulnscan.engine.audit.AuditService;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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
 * Wave 39 — scheduled multi-channel digests (daily/weekly/sla).
 * Armed by {@code VULNSCAN_CONTINUOUS_DIGESTS=true}.
 */
@Service
public class ContinuousDigestService {

    private static final Logger log = LoggerFactory.getLogger(ContinuousDigestService.class);

    private final NotificationChannelService notificationChannelService;
    private final AuditService auditService;
    private final AtomicBoolean armed = new AtomicBoolean(false);
    private final AtomicReference<Map<String, Object>> lastRun = new AtomicReference<>(Map.of());

    @Value("${vulnscan.continuous.digests:}")
    private String continuousProperty = "";

    public ContinuousDigestService(NotificationChannelService notificationChannelService,
                                   AuditService auditService) {
        this.notificationChannelService = notificationChannelService;
        this.auditService = auditService;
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
