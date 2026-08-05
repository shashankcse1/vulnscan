package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuSlaBoardAlertEntity;
import com.vulnscan.core.entity.EuSlaBoardAlertSyncRunEntity;
import com.vulnscan.core.entity.EuSlaBoardSnapshotEntity;
import com.vulnscan.core.repository.EuSlaBoardAlertRepository;
import com.vulnscan.core.repository.EuSlaBoardAlertSyncRunRepository;
import com.vulnscan.core.repository.EuSlaBoardSnapshotRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.notify.NotificationChannelService;
import com.vulnscan.engine.tenant.TenantAccessGuard;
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
 * Wave 171 — EU SLA board → alerts/digest bridge lite.
 * When Wave 168 refresh shows worsening open-count totals vs prior snapshot, create alerts.
 * Not PagerDuty SaaS / not SIEM.
 */
@Service
public class EuSlaBoardAlertService {

    public static final String CUE =
            "EU SLA board alert bridge lite — not PagerDuty SaaS / not SIEM";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String[] COUNT_KEYS = {
            "cvdTriageOverdue", "cvdFixOverdue", "nis2EarlyWarningOverdue",
            "nis2NotificationOverdue", "supportWatchesOpen", "euAlertsOpen", "cvdTriageSpam"
    };

    private static final String[] CRITICAL_SLA_KEYS = {
            "cvdTriageOverdue", "cvdFixOverdue", "nis2EarlyWarningOverdue", "nis2NotificationOverdue"
    };

    private final EuSlaBoardAlertRepository alertRepository;
    private final EuSlaBoardAlertSyncRunRepository syncRunRepository;
    private final EuSlaBoardSnapshotRepository snapshotRepository;
    private final AuditService auditService;
    private final TenantAccessGuard tenantAccessGuard;
    private final NotificationChannelService notificationChannelService;

    public EuSlaBoardAlertService(EuSlaBoardAlertRepository alertRepository,
                                  EuSlaBoardAlertSyncRunRepository syncRunRepository,
                                  EuSlaBoardSnapshotRepository snapshotRepository,
                                  AuditService auditService,
                                  TenantAccessGuard tenantAccessGuard,
                                  @Autowired(required = false) NotificationChannelService notificationChannelService) {
        this.alertRepository = alertRepository;
        this.syncRunRepository = syncRunRepository;
        this.snapshotRepository = snapshotRepository;
        this.auditService = auditService;
        this.tenantAccessGuard = tenantAccessGuard;
        this.notificationChannelService = notificationChannelService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listAlerts(UUID tenantId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuSlaBoardAlertEntity a : alertsFor(tenantId)) {
            if (st != null && !st.equals(a.getStatus())) continue;
            items.add(alertView(a));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 171);
        out.put("cue", CUE);
        return out;
    }

    /** Wave 196 — guarded fetch-by-id; another tenant's alert is a 403, not a silent read. */
    @Transactional(readOnly = true)
    public Map<String, Object> getAlert(UUID id, UUID tenantId) {
        EuSlaBoardAlertEntity a = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("alert not found"));
        tenantAccessGuard.assertSameTenant(tenantId, a.getTenantId());
        Map<String, Object> out = alertView(a);
        out.put("tenantId", a.getTenantId() == null ? null : a.getTenantId().toString());
        out.put("wave", 196);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuSlaBoardAlertEntity> all = alertsFor(tenantId);
        int open = 0, acked = 0, closed = 0;
        int openCountRise = 0, criticalSla = 0, intakeAbuse = 0;
        for (EuSlaBoardAlertEntity a : all) {
            switch (a.getStatus() == null ? "OPEN" : a.getStatus()) {
                case "ACKED" -> acked++;
                case "CLOSED" -> closed++;
                default -> open++;
            }
            switch (a.getAlertType() == null ? "" : a.getAlertType()) {
                case "OPEN_COUNT_RISE" -> openCountRise++;
                case "CRITICAL_SLA" -> criticalSla++;
                case "INTAKE_ABUSE" -> intakeAbuse++;
                default -> { }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("open", open);
        out.put("acked", acked);
        out.put("closed", closed);
        out.put("openCountRise", openCountRise);
        out.put("criticalSla", criticalSla);
        out.put("intakeAbuse", intakeAbuse);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 171);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<EuSlaBoardSnapshotEntity> snaps = snapshotsFor(tenantId);
        Map<String, Object> sum = summary(tenantId);
        List<String> gaps = new ArrayList<>();
        if (snaps.size() < 2) {
            gaps.add("Need ≥2 SLA board snapshots before evaluate can compare open counts");
        }
        if (intVal(sum.get("open")) > 0) {
            gaps.add("Open SLA board alerts — run digest or ack");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("snapshotCount", snaps.size());
        out.put("canEvaluate", snaps.size() >= 2);
        out.put("openAlerts", sum.get("open"));
        out.put("totalAlerts", sum.get("total"));
        out.put("notificationChannelsAvailable", notificationChannelService != null);
        out.put("gaps", gaps);
        out.put("wave", 171);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = flag(body, "forceSeed", false);

        EuSlaBoardSnapshotEntity current;
        EuSlaBoardSnapshotEntity previous;

        if (forceSeed) {
            Instant now = Instant.now();
            previous = seedSnapshot(tenantId, "GREEN",
                    Map.of("cvdTriageOverdue", 0, "nis2NotificationOverdue", 0,
                            "euAlertsOpen", 0, "cvdTriageSpam", 0),
                    now.minusSeconds(3600));
            current = seedSnapshot(tenantId, "RED",
                    Map.of("cvdTriageOverdue", 2, "nis2NotificationOverdue", 1,
                            "euAlertsOpen", 1, "cvdTriageSpam", 3),
                    now);
        } else {
            List<EuSlaBoardSnapshotEntity> snaps = snapshotsFor(tenantId);
            if (snaps.size() < 2) {
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("dryRun", dryRun);
                out.put("evaluated", false);
                out.put("reason", "need at least 2 SLA board snapshots — run refresh or forceSeed");
                out.put("snapshotCount", snaps.size());
                out.put("alertsCreated", 0);
                out.put("items", List.of());
                out.put("wave", 171);
                out.put("cue", CUE);
                return out;
            }
            current = snaps.get(0);
            previous = snaps.get(1);
        }

        List<Map<String, Object>> planned = planAlerts(previous, current);
        List<Map<String, Object>> created = new ArrayList<>();

        if (!dryRun) {
            for (Map<String, Object> p : planned) {
                created.add(alertView(persistAlert(tenantId, p)));
            }
            recordRun(tenantId, forceSeed ? "evaluate-forceSeed" : "evaluate", false,
                    created.size(), planned.size(),
                    "prev=" + previous.getScoreCue() + " cur=" + current.getScoreCue(), actor);
            auditService.record("EU_SLA_BOARD_ALERT_EVALUATE", actor, "EuSlaBoardAlert", null,
                    "created=" + created.size(), tenantId);
        } else {
            created.addAll(planned);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("evaluated", true);
        out.put("previousSnapshotId", previous.getId().toString());
        out.put("currentSnapshotId", current.getId().toString());
        out.put("previousScoreCue", previous.getScoreCue());
        out.put("currentScoreCue", current.getScoreCue());
        out.put("alertsCreated", dryRun ? 0 : created.size());
        out.put("items", created);
        out.put("wave", 171);
        out.put("cue", dryRun ? "Evaluate dry-run — set dryRun:false to persist alerts" : CUE);
        return out;
    }

    /** One-way hook from EuSlaOperationsBoardService.refresh after snapshot persist. */
    public Map<String, Object> boardRefreshHook(UUID tenantId, String actor) {
        try {
            return evaluate(Map.of("dryRun", false), tenantId, actor);
        } catch (Exception ex) {
            return Map.of("ok", false, "error", ex.getMessage(), "wave", 171);
        }
    }

    @Transactional
    public Map<String, Object> ack(UUID id, Map<String, Object> body, UUID tenantId, String actor) {
        EuSlaBoardAlertEntity a = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("alert not found"));
        tenantAccessGuard.assertSameTenant(tenantId, a.getTenantId());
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
        auditService.record("EU_SLA_BOARD_ALERT_ACK", actor, "EuSlaBoardAlert",
                id.toString(), "status=ACKED", tenantId);
        Map<String, Object> out = alertView(a);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> digest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<EuSlaBoardAlertEntity> open = openAlerts(tenantId);
        List<Map<String, Object>> alertItems = open.stream().map(EuSlaBoardAlertService::alertView).toList();

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("kind", "eu-sla-board-alerts");
        payload.put("wave", 171);
        payload.put("openCount", open.size());
        payload.put("alerts", alertItems);
        payload.put("subject", "EU SLA board worsening digest — " + open.size() + " open alert(s)");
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
            notify.put("event", "digest.eu-sla-board");
            notify.put("plannedPayload", payload);
        } else {
            notify = new LinkedHashMap<>(notificationChannelService.fanOut("digest.eu-sla-board", payload));
            notify.put("dryRun", false);
            notify.put("available", true);
            auditService.record("EU_SLA_BOARD_ALERT_DIGEST", actor, "EuSlaBoardAlert", null,
                    "open=" + open.size() + " sent=" + notify.getOrDefault("sent", 0), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("openCount", open.size());
        out.put("digest", payload);
        out.put("notify", notify);
        out.put("wave", 171);
        out.put("cue", dryRun
                ? "Digest dry-run (default) — set dryRun:false to fan-out digest.eu-sla-board"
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
            auditService.record("EU_SLA_BOARD_ALERT_SYNC", actor, "EuSlaBoardAlert", null,
                    "seeded=" + created.size(), tenantId);
        } else {
            created.addAll(seeds);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", forceSeed ? "alerts-forceSeed" : "alerts-sync");
        out.put("seeded", dryRun ? 0 : created.size());
        out.put("items", created);
        out.put("wave", 171);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to seed lab alerts" : CUE);
        return out;
    }

    private List<Map<String, Object>> planAlerts(EuSlaBoardSnapshotEntity previous,
                                                   EuSlaBoardSnapshotEntity current) {
        List<Map<String, Object>> out = new ArrayList<>();
        Map<String, Object> prevCounts = parseJson(previous.getOpenCountsJson());
        Map<String, Object> curCounts = parseJson(current.getOpenCountsJson());

        int prevTotal = sumCounts(prevCounts);
        int curTotal = sumCounts(curCounts);

        if (curTotal > prevTotal) {
            out.add(Map.of(
                    "alertType", "OPEN_COUNT_RISE",
                    "previousOpenTotal", prevTotal,
                    "currentOpenTotal", curTotal,
                    "detail", "Total open SLA counts rose " + prevTotal + " → " + curTotal));
        }

        if (scoreCueWorsened(previous.getScoreCue(), current.getScoreCue())
                || criticalSlaWorsened(prevCounts, curCounts)) {
            out.add(Map.of(
                    "alertType", "CRITICAL_SLA",
                    "previousOpenTotal", prevTotal,
                    "currentOpenTotal", curTotal,
                    "detail", "Critical SLA worsened — score cue "
                            + nullSafe(previous.getScoreCue()) + " → " + nullSafe(current.getScoreCue())));
        }

        int prevSpam = intVal(prevCounts.get("cvdTriageSpam"));
        int curSpam = intVal(curCounts.get("cvdTriageSpam"));
        if (curSpam > prevSpam) {
            out.add(Map.of(
                    "alertType", "INTAKE_ABUSE",
                    "previousOpenTotal", prevSpam,
                    "currentOpenTotal", curSpam,
                    "detail", "CVD intake spam rose " + prevSpam + " → " + curSpam));
        }
        return out;
    }

    private static List<Map<String, Object>> labAlerts() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(Map.of(
                "alertType", "OPEN_COUNT_RISE",
                "previousOpenTotal", 0,
                "currentOpenTotal", 4,
                "detail", "Lab alert — total open SLA counts rose 0 → 4"));
        out.add(Map.of(
                "alertType", "CRITICAL_SLA",
                "previousOpenTotal", 1,
                "currentOpenTotal", 3,
                "detail", "Lab alert — critical SLA overdue counts worsened"));
        out.add(Map.of(
                "alertType", "INTAKE_ABUSE",
                "previousOpenTotal", 0,
                "currentOpenTotal", 2,
                "detail", "Lab alert — CVD intake spam submissions pending review"));
        return out;
    }

    private EuSlaBoardAlertEntity persistAlert(UUID tenantId, Map<String, Object> p) {
        EuSlaBoardAlertEntity e = new EuSlaBoardAlertEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setAlertType(String.valueOf(p.get("alertType")));
        e.setPreviousOpenTotal(intObj(p.get("previousOpenTotal")));
        e.setCurrentOpenTotal(intObj(p.get("currentOpenTotal")));
        e.setStatus("OPEN");
        e.setDetail(p.get("detail") == null ? null : String.valueOf(p.get("detail")));
        e.setCreatedAt(Instant.now());
        return alertRepository.save(e);
    }

    private EuSlaBoardSnapshotEntity seedSnapshot(UUID tenantId, String scoreCue,
                                                  Map<String, Object> counts, Instant createdAt) {
        EuSlaBoardSnapshotEntity snap = new EuSlaBoardSnapshotEntity();
        snap.setId(UUID.randomUUID());
        snap.setTenantId(tenantId);
        snap.setScoreCue(scoreCue);
        try {
            snap.setOpenCountsJson(MAPPER.writeValueAsString(counts));
        } catch (Exception e) {
            snap.setOpenCountsJson("{}");
        }
        snap.setCreatedAt(createdAt);
        return snapshotRepository.save(snap);
    }

    private static boolean scoreCueWorsened(String previous, String current) {
        return scoreCueRank(current) < scoreCueRank(previous);
    }

    private static boolean criticalSlaWorsened(Map<String, Object> prev, Map<String, Object> cur) {
        for (String key : CRITICAL_SLA_KEYS) {
            if (intVal(cur.get(key)) > intVal(prev.get(key))) return true;
        }
        return false;
    }

    private static int scoreCueRank(String cue) {
        if (cue == null) return 0;
        return switch (cue.trim().toUpperCase(Locale.ROOT)) {
            case "GREEN" -> 3;
            case "AMBER" -> 2;
            case "RED" -> 1;
            default -> 0;
        };
    }

    private static int sumCounts(Map<String, Object> counts) {
        int sum = 0;
        for (String key : COUNT_KEYS) {
            sum += intVal(counts.get(key));
        }
        return sum;
    }

    private List<EuSlaBoardSnapshotEntity> snapshotsFor(UUID tenantId) {
        return tenantId == null
                ? snapshotRepository.findAllByOrderByCreatedAtDesc()
                : snapshotRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<EuSlaBoardAlertEntity> alertsFor(UUID tenantId) {
        return tenantId == null
                ? alertRepository.findAllByOrderByCreatedAtDesc()
                : alertRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<EuSlaBoardAlertEntity> openAlerts(UUID tenantId) {
        if (tenantId == null) {
            return alertsFor(null).stream().filter(a -> "OPEN".equals(a.getStatus())).toList();
        }
        return alertRepository.findByTenantIdAndStatusOrderByCreatedAtDesc(tenantId, "OPEN");
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int created, int evaluated,
                           String detail, String actor) {
        EuSlaBoardAlertSyncRunEntity run = new EuSlaBoardAlertSyncRunEntity();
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
        List<EuSlaBoardAlertSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuSlaBoardAlertSyncRunEntity r : runs) {
            out.add(runView(r));
            if (out.size() >= limit) break;
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parseJson(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return MAPPER.readValue(json, new TypeReference<Map<String, Object>>() {});
        } catch (Exception e) {
            return Map.of();
        }
    }

    private static Map<String, Object> alertView(EuSlaBoardAlertEntity a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.getId().toString());
        m.put("tenantId", a.getTenantId() == null ? null : a.getTenantId().toString());
        m.put("alertType", a.getAlertType());
        m.put("previousOpenTotal", a.getPreviousOpenTotal());
        m.put("currentOpenTotal", a.getCurrentOpenTotal());
        m.put("status", a.getStatus());
        m.put("detail", a.getDetail());
        m.put("createdAt", a.getCreatedAt() == null ? null : a.getCreatedAt().toString());
        m.put("ackedAt", a.getAckedAt() == null ? null : a.getAckedAt().toString());
        return m;
    }

    private static Map<String, Object> runView(EuSlaBoardAlertSyncRunEntity r) {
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

    private static String nullSafe(String s) {
        return s == null ? "" : s;
    }

    private static Integer intObj(Object v) {
        if (v == null) return null;
        return intVal(v);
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
