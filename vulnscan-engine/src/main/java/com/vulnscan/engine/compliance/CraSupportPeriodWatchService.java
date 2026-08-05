package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CraSupportWatchEntity;
import com.vulnscan.core.entity.CraSupportWatchSyncRunEntity;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CraSupportWatchRepository;
import com.vulnscan.core.repository.CraSupportWatchSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.notify.NotificationChannelService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Wave 147 — CRA support-period expiry watch lite.
 * Watches ACTIVE product support end dates; raises OPEN watches when within 90 days or expired.
 * Digest cue via Wave 34 channels — not full lifecycle PLM SaaS / not manufacturer ERP.
 */
@Service
public class CraSupportPeriodWatchService {

    public static final String CUE =
            "CRA support-period expiry watch lite — not full lifecycle PLM SaaS / not manufacturer ERP";

    private static final int WARN_DAYS = 90;
    private static final int INFO_DAYS = 180;

    private final CraSupportWatchRepository watchRepository;
    private final CraSupportWatchSyncRunRepository syncRunRepository;
    private final CraProductRepository productRepository;
    private final CraNis2EvidenceService evidenceService;
    private final AuditService auditService;
    private final NotificationChannelService notificationChannelService;

    public CraSupportPeriodWatchService(CraSupportWatchRepository watchRepository,
                                        CraSupportWatchSyncRunRepository syncRunRepository,
                                        CraProductRepository productRepository,
                                        @Autowired(required = false) CraNis2EvidenceService evidenceService,
                                        AuditService auditService,
                                        @Autowired(required = false) NotificationChannelService notificationChannelService) {
        this.watchRepository = watchRepository;
        this.syncRunRepository = syncRunRepository;
        this.productRepository = productRepository;
        this.evidenceService = evidenceService;
        this.auditService = auditService;
        this.notificationChannelService = notificationChannelService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listWatches(UUID tenantId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraSupportWatchEntity w : watchesFor(tenantId)) {
            if (st != null && !st.equals(w.getWatchStatus())) continue;
            items.add(watchView(w));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CraSupportWatchEntity> all = watchesFor(tenantId);
        int open = 0, acked = 0, closed = 0;
        int critical = 0, warn = 0, info = 0;
        for (CraSupportWatchEntity w : all) {
            switch (w.getWatchStatus() == null ? "OPEN" : w.getWatchStatus()) {
                case "ACKED" -> acked++;
                case "CLOSED" -> closed++;
                default -> open++;
            }
            switch (w.getSeverity() == null ? "" : w.getSeverity()) {
                case "CRITICAL" -> critical++;
                case "WARN" -> warn++;
                case "INFO" -> info++;
                default -> { }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("open", open);
        out.put("acked", acked);
        out.put("closed", closed);
        out.put("critical", critical);
        out.put("warn", warn);
        out.put("info", info);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 147);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = flag(body, "forceSeed", false);

        if (forceSeed && !dryRun) {
            ensureLabProducts(tenantId, actor);
            patchLabSupportDates(tenantId);
        }

        Instant now = Instant.now();
        List<CraProductEntity> active = activeProducts(tenantId);
        List<Map<String, Object>> planned = new ArrayList<>();
        int evaluated = 0;

        for (CraProductEntity p : active) {
            if (p.getSupportPeriodEnd() == null) continue;
            evaluated++;
            Optional<Map<String, Object>> watchPlan = planWatch(p, now);
            watchPlan.ifPresent(planned::add);
        }

        List<Map<String, Object>> created = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> plan : planned) {
                CraSupportWatchEntity entity = persistWatch(tenantId, plan);
                created.add(watchView(entity));
            }
            recordRun(tenantId, forceSeed ? "evaluate-forceSeed" : "evaluate", false,
                    created.size(), evaluated,
                    "products=" + active.size() + " watches=" + created.size(), actor);
            auditService.record("CRA_SUPPORT_WATCH_EVALUATE", actor, "CraSupportWatch", null,
                    "created=" + created.size() + " evaluated=" + evaluated, tenantId);
        } else {
            created.addAll(planned);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "evaluate");
        out.put("forceSeed", forceSeed);
        out.put("productsScanned", active.size());
        out.put("productsEvaluated", evaluated);
        out.put("watchesCreated", dryRun ? 0 : created.size());
        out.put("items", created);
        out.put("cue", dryRun ? "Evaluate dry-run — set dryRun:false to persist watches" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> ack(UUID id, Map<String, Object> body, UUID tenantId, String actor) {
        CraSupportWatchEntity w = watchRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("watch not found"));
        if (tenantId != null && w.getTenantId() != null && !tenantId.equals(w.getTenantId())) {
            throw new IllegalArgumentException("watch not found");
        }
        if (!"OPEN".equals(w.getWatchStatus())) {
            throw new IllegalArgumentException("watch is not OPEN");
        }
        w.setWatchStatus("ACKED");
        w.setAckedAt(Instant.now());
        w.setUpdatedAt(Instant.now());
        if (body != null && body.get("note") != null) {
            String note = String.valueOf(body.get("note")).trim();
            if (!note.isBlank()) {
                w.setDetail(appendDetail(w.getDetail(), "acked: " + note));
            }
        }
        watchRepository.save(w);
        auditService.record("CRA_SUPPORT_WATCH_ACK", actor, "CraSupportWatch",
                id.toString(), "status=ACKED", tenantId);
        Map<String, Object> out = watchView(w);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> digest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<CraSupportWatchEntity> open = openWatches(tenantId);
        List<Map<String, Object>> watchItems = open.stream().map(CraSupportPeriodWatchService::watchView).toList();

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("kind", "cra-support-watches");
        payload.put("wave", 147);
        payload.put("openCount", open.size());
        payload.put("watches", watchItems);
        payload.put("subject", "CRA support-period expiry digest — " + open.size() + " open watch(es)");
        payload.put("generatedAt", Instant.now().toString());
        payload.put("tenantId", tenantId == null ? null : tenantId.toString());
        payload.put("cue", CUE);

        Map<String, Object> notify;
        if (notificationChannelService == null) {
            notify = new LinkedHashMap<>();
            notify.put("dryRun", dryRun);
            notify.put("available", false);
            notify.put("plannedPayload", payload);
            notify.put("cue", "No NotificationChannelService — planned digest payload only");
        } else if (dryRun) {
            notify = new LinkedHashMap<>();
            notify.put("dryRun", true);
            notify.put("available", true);
            notify.put("wouldFanOut", true);
            notify.put("event", "digest.cra-support-watch");
            notify.put("plannedPayload", payload);
        } else {
            notify = new LinkedHashMap<>(notificationChannelService.fanOut("digest.cra-support-watch", payload));
            notify.put("dryRun", false);
            notify.put("available", true);
            auditService.record("CRA_SUPPORT_WATCH_DIGEST", actor, "CraSupportWatch", null,
                    "open=" + open.size() + " sent=" + notify.getOrDefault("sent", 0), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("openCount", open.size());
        out.put("digest", payload);
        out.put("notify", notify);
        out.put("cue", dryRun
                ? "Digest dry-run (default) — set dryRun:false to fan-out digest.cra-support-watch"
                : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> seeds = forceSeed ? labWatches() : List.of();
        List<Map<String, Object>> created = new ArrayList<>();

        if (!dryRun) {
            for (Map<String, Object> s : seeds) {
                CraSupportWatchEntity entity = persistWatch(tenantId, s);
                created.add(watchView(entity));
            }
            recordRun(tenantId, forceSeed ? "watches-forceSeed" : "watches-sync", false,
                    created.size(), 0, "seeded=" + created.size(), actor);
            auditService.record("CRA_SUPPORT_WATCH_SYNC", actor, "CraSupportWatch", null,
                    "seeded=" + created.size(), tenantId);
        } else {
            created.addAll(seeds);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", forceSeed ? "watches-forceSeed" : "watches-sync");
        out.put("seeded", dryRun ? 0 : created.size());
        out.put("items", created);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to seed lab watches" : CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<CraProductEntity> active = activeProducts(tenantId);
        long withEnd = active.stream().filter(p -> p.getSupportPeriodEnd() != null).count();
        long soonOrExpired = active.stream()
                .filter(p -> p.getSupportPeriodEnd() != null)
                .filter(p -> {
                    long days = ChronoUnit.DAYS.between(Instant.now(), p.getSupportPeriodEnd());
                    return days <= WARN_DAYS;
                })
                .count();
        Map<String, Object> sum = summary(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("activeProducts", active.size());
        out.put("withSupportPeriodEnd", withEnd);
        out.put("soonOrExpiredProducts", soonOrExpired);
        out.put("warnThresholdDays", WARN_DAYS);
        out.put("infoThresholdDays", INFO_DAYS);
        out.put("openWatches", sum.get("open"));
        out.put("totalWatches", sum.get("total"));
        out.put("notificationChannelsAvailable", notificationChannelService != null);
        out.put("gaps", buildGaps(active, sum));
        out.put("wave", 147);
        out.put("cue", CUE);
        return out;
    }

    // --- internals ---

    private void ensureLabProducts(UUID tenantId, String actor) {
        if (evidenceService != null) {
            evidenceService.syncProducts(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private void patchLabSupportDates(UUID tenantId) {
        Instant now = Instant.now();
        patchProductSupport(tenantId, "edge-gateway-fw", now.minus(Duration.ofDays(14)));
        patchProductSupport(tenantId, "vulnscan-server", now.plus(Duration.ofDays(45)));
        patchProductSupport(tenantId, "iot-sensor-hub", now.plus(Duration.ofDays(120)));
    }

    private void patchProductSupport(UUID tenantId, String remoteId, Instant end) {
        CraProductEntity p = (tenantId == null
                ? productRepository.findByRemoteId(remoteId)
                : productRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElse(null);
        if (p == null || !"ACTIVE".equalsIgnoreCase(p.getStatus())) return;
        p.setSupportPeriodEnd(end);
        p.setUpdatedAt(Instant.now());
        productRepository.save(p);
    }

    private Optional<Map<String, Object>> planWatch(CraProductEntity p, Instant now) {
        Instant end = p.getSupportPeriodEnd();
        if (end == null) return Optional.empty();
        long days = ChronoUnit.DAYS.between(now.truncatedTo(ChronoUnit.DAYS),
                end.truncatedTo(ChronoUnit.DAYS));
        String severity;
        if (days < 0) {
            severity = "CRITICAL";
        } else if (days <= WARN_DAYS) {
            severity = "WARN";
        } else if (days <= INFO_DAYS) {
            severity = "INFO";
        } else {
            return Optional.empty();
        }
        String detail = days < 0
                ? "Support period expired " + Math.abs(days) + " day(s) ago for " + p.getName()
                : "Support period ends in " + days + " day(s) for " + p.getName();
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("productRemoteId", p.getRemoteId());
        plan.put("productName", p.getName());
        plan.put("supportPeriodEnd", end);
        plan.put("severity", severity);
        plan.put("daysRemaining", (int) days);
        plan.put("detail", detail);
        return Optional.of(plan);
    }

    private CraSupportWatchEntity persistWatch(UUID tenantId, Map<String, Object> p) {
        String remoteId = String.valueOf(p.get("productRemoteId"));
        CraSupportWatchEntity e = watchRepository
                .findByTenantIdAndProductRemoteIdAndWatchStatus(tenantId, remoteId, "OPEN")
                .orElseGet(CraSupportWatchEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setWatchStatus("OPEN");
        }
        e.setTenantId(tenantId);
        e.setProductRemoteId(remoteId);
        e.setProductName(String.valueOf(p.get("productName")));
        Object end = p.get("supportPeriodEnd");
        if (end instanceof Instant inst) {
            e.setSupportPeriodEnd(inst);
        } else if (end != null) {
            e.setSupportPeriodEnd(Instant.parse(String.valueOf(end)));
        }
        e.setSeverity(String.valueOf(p.get("severity")));
        if (p.get("daysRemaining") instanceof Number n) {
            e.setDaysRemaining(n.intValue());
        }
        e.setDetail(p.get("detail") == null ? null : String.valueOf(p.get("detail")));
        e.setUpdatedAt(Instant.now());
        return watchRepository.save(e);
    }

    private static List<Map<String, Object>> labWatches() {
        Instant now = Instant.now();
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(labWatch("edge-gateway-fw", "Edge Gateway Firmware",
                now.minus(Duration.ofDays(14)), "CRITICAL", -14,
                "Lab watch — support period expired 14 days ago"));
        out.add(labWatch("vulnscan-server", "VulnScan Server",
                now.plus(Duration.ofDays(45)), "WARN", 45,
                "Lab watch — support period ends in 45 days"));
        out.add(labWatch("iot-sensor-hub", "IoT Sensor Hub",
                now.plus(Duration.ofDays(120)), "INFO", 120,
                "Lab watch — support period ends in 120 days (INFO tier)"));
        return out;
    }

    private static Map<String, Object> labWatch(String remoteId, String name, Instant end,
                                                 String severity, int daysRemaining, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("productRemoteId", remoteId);
        m.put("productName", name);
        m.put("supportPeriodEnd", end);
        m.put("severity", severity);
        m.put("daysRemaining", daysRemaining);
        m.put("detail", detail);
        return m;
    }

    private List<CraProductEntity> activeProducts(UUID tenantId) {
        List<CraProductEntity> all = tenantId == null
                ? productRepository.findAllByOrderByNameAsc()
                : productRepository.findByTenantIdOrderByNameAsc(tenantId);
        return all.stream()
                .filter(p -> "ACTIVE".equalsIgnoreCase(p.getStatus()))
                .toList();
    }

    private List<CraSupportWatchEntity> watchesFor(UUID tenantId) {
        return tenantId == null
                ? watchRepository.findAllByOrderByCreatedAtDesc()
                : watchRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<CraSupportWatchEntity> openWatches(UUID tenantId) {
        if (tenantId == null) {
            return watchesFor(null).stream().filter(w -> "OPEN".equals(w.getWatchStatus())).toList();
        }
        return watchRepository.findByTenantIdAndWatchStatusOrderByCreatedAtDesc(tenantId, "OPEN");
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int created, int evaluated,
                           String detail, String actor) {
        CraSupportWatchSyncRunEntity run = new CraSupportWatchSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setWatchesCreated(created);
        run.setWatchesEvaluated(evaluated);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CraSupportWatchSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CraSupportWatchSyncRunEntity r : runs) {
            out.add(runView(r));
            if (out.size() >= limit) break;
        }
        return out;
    }

    private static List<String> buildGaps(List<CraProductEntity> active, Map<String, Object> sum) {
        List<String> gaps = new ArrayList<>();
        long missing = active.stream().filter(p -> p.getSupportPeriodEnd() == null).count();
        if (missing > 0) {
            gaps.add(missing + " ACTIVE product(s) missing supportPeriodEnd — cannot evaluate");
        }
        if (intVal(sum.get("open")) > 0) {
            gaps.add("Open CRA support watches — run digest or ack");
        }
        return gaps;
    }

    static Map<String, Object> watchView(CraSupportWatchEntity w) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", w.getId().toString());
        m.put("tenantId", w.getTenantId() == null ? null : w.getTenantId().toString());
        m.put("productRemoteId", w.getProductRemoteId());
        m.put("productName", w.getProductName());
        m.put("supportPeriodEnd", w.getSupportPeriodEnd() == null ? null : w.getSupportPeriodEnd().toString());
        m.put("watchStatus", w.getWatchStatus());
        m.put("severity", w.getSeverity());
        m.put("daysRemaining", w.getDaysRemaining());
        m.put("detail", w.getDetail());
        m.put("createdAt", w.getCreatedAt() == null ? null : w.getCreatedAt().toString());
        m.put("updatedAt", w.getUpdatedAt() == null ? null : w.getUpdatedAt().toString());
        m.put("ackedAt", w.getAckedAt() == null ? null : w.getAckedAt().toString());
        return m;
    }

    private static Map<String, Object> runView(CraSupportWatchSyncRunEntity r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId().toString());
        m.put("mode", r.getMode());
        m.put("dryRun", r.isDryRun());
        m.put("watchesCreated", r.getWatchesCreated());
        m.put("watchesEvaluated", r.getWatchesEvaluated());
        m.put("detail", r.getDetail());
        m.put("actor", r.getActor());
        m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
        return m;
    }

    private static String appendDetail(String existing, String extra) {
        if (existing == null || existing.isBlank()) return extra;
        String combined = existing + " | " + extra;
        return combined.length() > 2040 ? combined.substring(0, 2037) + "..." : combined;
    }

    private static boolean flag(Map<String, Object> body, String key, boolean defaultValue) {
        if (body == null || !body.containsKey(key) || body.get(key) == null) return defaultValue;
        Object v = body.get(key);
        if (v instanceof Boolean b) return b;
        String s = String.valueOf(v).trim();
        if (s.isEmpty()) return defaultValue;
        return "true".equalsIgnoreCase(s) || "1".equals(s);
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0;
        }
    }
}
