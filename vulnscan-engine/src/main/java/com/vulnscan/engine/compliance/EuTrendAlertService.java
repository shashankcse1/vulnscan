package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.EuTrendAlertEntity;
import com.vulnscan.core.entity.EuTrendAlertSyncRunEntity;
import com.vulnscan.core.repository.EuTrendAlertRepository;
import com.vulnscan.core.repository.EuTrendAlertSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.notify.NotificationChannelService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 177 — EU readiness trend → alert bridge lite.
 * When Wave 174 trend board shows worsening grade/score/module-gap series, create alerts.
 * Not BI SaaS / not PagerDuty / not SIEM.
 */
@Service
public class EuTrendAlertService {

    public static final String CUE =
            "EU readiness trend alert bridge lite — not BI SaaS / not PagerDuty / not SIEM";

    private final EuTrendAlertRepository alertRepository;
    private final EuTrendAlertSyncRunRepository syncRunRepository;
    private final AuditService auditService;
    private final NotificationChannelService notificationChannelService;
    private final ObjectProvider<EuReadinessTrendBoardService> trendBoardProvider;

    public EuTrendAlertService(EuTrendAlertRepository alertRepository,
                               EuTrendAlertSyncRunRepository syncRunRepository,
                               AuditService auditService,
                               @Autowired(required = false) NotificationChannelService notificationChannelService,
                               ObjectProvider<EuReadinessTrendBoardService> trendBoardProvider) {
        this.alertRepository = alertRepository;
        this.syncRunRepository = syncRunRepository;
        this.auditService = auditService;
        this.notificationChannelService = notificationChannelService;
        this.trendBoardProvider = trendBoardProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listAlerts(UUID tenantId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuTrendAlertEntity a : alertsFor(tenantId)) {
            if (st != null && !st.equals(a.getStatus())) continue;
            items.add(alertView(a));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 177);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuTrendAlertEntity> all = alertsFor(tenantId);
        int open = 0, acked = 0, closed = 0;
        int gradeDrop = 0, scoreDrop = 0, gapRise = 0;
        for (EuTrendAlertEntity a : all) {
            switch (a.getStatus() == null ? "OPEN" : a.getStatus()) {
                case "ACKED" -> acked++;
                case "CLOSED" -> closed++;
                default -> open++;
            }
            switch (a.getAlertType() == null ? "" : a.getAlertType()) {
                case "TREND_GRADE_DROP" -> gradeDrop++;
                case "TREND_SCORE_DROP" -> scoreDrop++;
                case "MODULE_GAP_RISE" -> gapRise++;
                default -> { }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("open", open);
        out.put("acked", acked);
        out.put("closed", closed);
        out.put("gradeDrop", gradeDrop);
        out.put("scoreDrop", scoreDrop);
        out.put("gapRise", gapRise);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 177);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        EuReadinessTrendBoardService trendBoard = trendBoardProvider.getIfAvailable();
        Map<String, Object> boardReadiness = trendBoard == null ? Map.of() : trendBoard.readiness(tenantId);
        Map<String, Object> sum = summary(tenantId);
        List<String> gaps = new ArrayList<>();
        if (trendBoard == null) {
            gaps.add("EuReadinessTrendBoardService unavailable");
        } else if (!Boolean.TRUE.equals(boardReadiness.get("canRefresh"))) {
            gaps.add("No EU readiness trend board data — run evaluate with forceSeed");
        }
        if (intVal(sum.get("open")) > 0) {
            gaps.add("Open EU trend alerts — run digest or ack");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("trendBoardAvailable", trendBoard != null);
        out.put("sourceSnapshotCount", boardReadiness.get("sourceSnapshotCount"));
        out.put("canEvaluate", trendBoard != null);
        out.put("openAlerts", sum.get("open"));
        out.put("totalAlerts", sum.get("total"));
        out.put("notificationChannelsAvailable", notificationChannelService != null);
        out.put("gaps", gaps);
        out.put("wave", 177);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = flag(body, "forceSeed", false);

        EuReadinessTrendBoardService trendBoard = trendBoardProvider.getIfAvailable();
        if (forceSeed && !dryRun && trendBoard != null) {
            trendBoard.refresh(Map.of("forceSeed", true, "dryRun", false, "limit", 12), tenantId, actor);
        }
        Map<String, Object> trendSummary = trendBoard == null ? Map.of() : trendBoard.summary(tenantId);
        List<Map<String, Object>> gradeSeries = listOf(trendSummary.get("gradeSeries"));
        List<Map<String, Object>> scoreSeries = listOf(trendSummary.get("scoreSeries"));
        List<Map<String, Object>> moduleGapSeries = listOf(trendSummary.get("moduleGapSeries"));

        if (!forceSeed && gradeSeries.size() < 2 && scoreSeries.size() < 2) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", dryRun);
            out.put("evaluated", false);
            out.put("reason", "need an EU readiness trend board with >=2 points — run refresh or forceSeed");
            out.put("alertsCreated", 0);
            out.put("items", List.of());
            out.put("wave", 177);
            out.put("cue", CUE);
            return out;
        }

        List<Map<String, Object>> planned = planAlerts(gradeSeries, scoreSeries, moduleGapSeries, forceSeed);
        List<Map<String, Object>> created = new ArrayList<>();

        if (!dryRun) {
            for (Map<String, Object> p : planned) {
                created.add(alertView(persistAlert(tenantId, p)));
            }
            recordRun(tenantId, forceSeed ? "evaluate-forceSeed" : "evaluate", false,
                    created.size(), planned.size(), "gradePoints=" + gradeSeries.size(), actor);
            auditService.record("EU_TREND_ALERT_EVALUATE", actor, "EuTrendAlert", null,
                    "created=" + created.size(), tenantId);
        } else {
            created.addAll(planned);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("evaluated", true);
        out.put("gradePoints", gradeSeries.size());
        out.put("scorePoints", scoreSeries.size());
        out.put("moduleGapPoints", moduleGapSeries.size());
        out.put("alertsCreated", dryRun ? 0 : created.size());
        out.put("items", created);
        out.put("wave", 177);
        out.put("cue", dryRun ? "Evaluate dry-run — set dryRun:false to persist alerts" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> ack(UUID id, Map<String, Object> body, UUID tenantId, String actor) {
        EuTrendAlertEntity a = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("alert not found"));
        if (tenantId != null && a.getTenantId() != null && !tenantId.equals(a.getTenantId())) {
            throw new IllegalArgumentException("alert not found");
        }
        if (!"OPEN".equals(a.getStatus())) {
            throw new IllegalArgumentException("alert is not OPEN");
        }
        a.setStatus("ACKED");
        a.setAckedAt(Instant.now());
        if (body != null && body.get("note") != null) {
            String note = String.valueOf(body.get("note")).trim();
            if (!note.isBlank()) {
                a.setDetail(appendDetail(a.getDetail(), "acked: " + note));
            }
        }
        alertRepository.save(a);
        auditService.record("EU_TREND_ALERT_ACK", actor, "EuTrendAlert",
                id.toString(), "status=ACKED", tenantId);
        Map<String, Object> out = alertView(a);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> digest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<EuTrendAlertEntity> open = openAlerts(tenantId);
        List<Map<String, Object>> alertItems = open.stream().map(EuTrendAlertService::alertView).toList();

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("kind", "eu-trend-alerts");
        payload.put("wave", 177);
        payload.put("openCount", open.size());
        payload.put("alerts", alertItems);
        payload.put("subject", "EU readiness trend digest — " + open.size() + " open alert(s)");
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
            notify.put("event", "digest.eu-trend-alerts");
            notify.put("plannedPayload", payload);
        } else {
            notify = new LinkedHashMap<>(notificationChannelService.fanOut("digest.eu-trend-alerts", payload));
            notify.put("dryRun", false);
            notify.put("available", true);
            auditService.record("EU_TREND_ALERT_DIGEST", actor, "EuTrendAlert", null,
                    "open=" + open.size() + " sent=" + notify.getOrDefault("sent", 0), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("openCount", open.size());
        out.put("digest", payload);
        out.put("notify", notify);
        out.put("wave", 177);
        out.put("cue", dryRun
                ? "Digest dry-run (default) — set dryRun:false to fan-out digest.eu-trend-alerts"
                : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> seeds = forceSeed ? labAlerts() : List.of();
        List<Map<String, Object>> created = new ArrayList<>();

        if (!dryRun) {
            for (Map<String, Object> s : seeds) {
                created.add(alertView(persistAlert(tenantId, s)));
            }
            recordRun(tenantId, forceSeed ? "alerts-forceSeed" : "alerts-sync", false,
                    created.size(), 0, "seeded=" + created.size(), actor);
            auditService.record("EU_TREND_ALERT_SYNC", actor, "EuTrendAlert", null,
                    "seeded=" + created.size(), tenantId);
        } else {
            created.addAll(seeds);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", forceSeed ? "alerts-forceSeed" : "alerts-sync");
        out.put("seeded", dryRun ? 0 : created.size());
        out.put("items", created);
        out.put("wave", 177);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to seed lab alerts" : CUE);
        return out;
    }

    private List<Map<String, Object>> planAlerts(List<Map<String, Object>> gradeSeries,
                                                   List<Map<String, Object>> scoreSeries,
                                                   List<Map<String, Object>> moduleGapSeries,
                                                   boolean forceSeed) {
        List<Map<String, Object>> out = new ArrayList<>();

        if (gradeSeries.size() >= 2) {
            String first = strVal(gradeSeries.get(0).get("grade"));
            String last = strVal(gradeSeries.get(gradeSeries.size() - 1).get("grade"));
            if (gradeRank(last) < gradeRank(first)) {
                out.add(Map.of(
                        "alertType", "TREND_GRADE_DROP",
                        "previousValue", first,
                        "currentValue", last,
                        "detail", "EU readiness grade worsened " + first + " → " + last));
            }
        }

        if (scoreSeries.size() >= 2) {
            double first = doubleVal(scoreSeries.get(0).get("scorePercent"));
            double last = doubleVal(scoreSeries.get(scoreSeries.size() - 1).get("scorePercent"));
            if (last < first) {
                out.add(Map.of(
                        "alertType", "TREND_SCORE_DROP",
                        "previousValue", fmt(first),
                        "currentValue", fmt(last),
                        "detail", "EU readiness score dropped " + fmt(first) + "% → " + fmt(last) + "%"));
            }
        }

        boolean gapRise = false;
        if (moduleGapSeries.size() >= 2) {
            int first = intVal(moduleGapSeries.get(0).get("gapCount"));
            int last = intVal(moduleGapSeries.get(moduleGapSeries.size() - 1).get("gapCount"));
            if (last > first) {
                gapRise = true;
                out.add(Map.of(
                        "alertType", "MODULE_GAP_RISE",
                        "previousValue", String.valueOf(first),
                        "currentValue", String.valueOf(last),
                        "detail", "EU module gap count rose " + first + " → " + last));
            }
        }
        if (!gapRise && forceSeed) {
            out.add(Map.of(
                    "alertType", "MODULE_GAP_RISE",
                    "previousValue", "1",
                    "currentValue", "2",
                    "detail", "Lab alert — module gap count rise (insufficient live series variance)"));
        }
        return out;
    }

    private static List<Map<String, Object>> labAlerts() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(Map.of(
                "alertType", "TREND_GRADE_DROP",
                "previousValue", "B",
                "currentValue", "D",
                "detail", "Lab alert — EU readiness grade worsened B → D"));
        out.add(Map.of(
                "alertType", "TREND_SCORE_DROP",
                "previousValue", "88.0",
                "currentValue", "76.0",
                "detail", "Lab alert — EU readiness score dropped 88.0% → 76.0%"));
        out.add(Map.of(
                "alertType", "MODULE_GAP_RISE",
                "previousValue", "1",
                "currentValue", "2",
                "detail", "Lab alert — module gap count rose 1 → 2"));
        return out;
    }

    private EuTrendAlertEntity persistAlert(UUID tenantId, Map<String, Object> p) {
        EuTrendAlertEntity e = new EuTrendAlertEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setAlertType(String.valueOf(p.get("alertType")));
        e.setPreviousValue(p.get("previousValue") == null ? null : String.valueOf(p.get("previousValue")));
        e.setCurrentValue(p.get("currentValue") == null ? null : String.valueOf(p.get("currentValue")));
        e.setStatus("OPEN");
        e.setDetail(p.get("detail") == null ? null : String.valueOf(p.get("detail")));
        e.setCreatedAt(Instant.now());
        return alertRepository.save(e);
    }

    private static int gradeRank(String grade) {
        if (grade == null) return -1;
        return switch (grade.trim().toUpperCase(Locale.ROOT)) {
            case "A" -> 4;
            case "B" -> 3;
            case "C" -> 2;
            case "D" -> 1;
            case "F" -> 0;
            default -> -1;
        };
    }

    private List<EuTrendAlertEntity> alertsFor(UUID tenantId) {
        return tenantId == null
                ? alertRepository.findAllByOrderByCreatedAtDesc()
                : alertRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<EuTrendAlertEntity> openAlerts(UUID tenantId) {
        if (tenantId == null) {
            return alertsFor(null).stream().filter(a -> "OPEN".equals(a.getStatus())).toList();
        }
        return alertRepository.findByTenantIdAndStatusOrderByCreatedAtDesc(tenantId, "OPEN");
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int created, int evaluated,
                           String detail, String actor) {
        EuTrendAlertSyncRunEntity run = new EuTrendAlertSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setAlertsCreated(created);
        run.setAlertsEvaluated(evaluated);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<EuTrendAlertSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuTrendAlertSyncRunEntity r : runs) {
            out.add(runView(r));
            if (out.size() >= limit) break;
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> listOf(Object v) {
        if (v instanceof List<?> list) {
            List<Map<String, Object>> out = new ArrayList<>();
            for (Object o : list) {
                if (o instanceof Map<?, ?> m) out.add((Map<String, Object>) m);
            }
            return out;
        }
        return List.of();
    }

    private static Map<String, Object> alertView(EuTrendAlertEntity a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.getId().toString());
        m.put("tenantId", a.getTenantId() == null ? null : a.getTenantId().toString());
        m.put("alertType", a.getAlertType());
        m.put("previousValue", a.getPreviousValue());
        m.put("currentValue", a.getCurrentValue());
        m.put("status", a.getStatus());
        m.put("detail", a.getDetail());
        m.put("createdAt", a.getCreatedAt() == null ? null : a.getCreatedAt().toString());
        m.put("ackedAt", a.getAckedAt() == null ? null : a.getAckedAt().toString());
        return m;
    }

    private static Map<String, Object> runView(EuTrendAlertSyncRunEntity r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId().toString());
        m.put("mode", r.getMode());
        m.put("dryRun", r.isDryRun());
        m.put("alertsCreated", r.getAlertsCreated());
        m.put("alertsEvaluated", r.getAlertsEvaluated());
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

    private static String strVal(Object v) {
        return v == null ? "" : String.valueOf(v);
    }

    private static String fmt(double d) {
        return String.valueOf(Math.round(d * 100.0) / 100.0);
    }

    private static double doubleVal(Object v) {
        if (v instanceof Number n) return n.doubleValue();
        if (v == null) return 0.0;
        try { return Double.parseDouble(String.valueOf(v)); }
        catch (NumberFormatException e) { return 0.0; }
    }

    private static boolean flag(Map<String, Object> body, String key, boolean defaultValue) {
        if (body == null || !body.containsKey(key) || body.get(key) == null) return defaultValue;
        Object v = body.get(key);
        if (v instanceof Boolean b) return b;
        return "true".equalsIgnoreCase(String.valueOf(v).trim()) || "1".equals(String.valueOf(v).trim());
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
