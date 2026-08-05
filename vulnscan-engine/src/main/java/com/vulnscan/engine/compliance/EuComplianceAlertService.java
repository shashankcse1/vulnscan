package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuComplianceAlertEntity;
import com.vulnscan.core.entity.EuComplianceAlertSyncRunEntity;
import com.vulnscan.core.entity.EuComplianceSnapshotEntity;
import com.vulnscan.core.repository.EuComplianceAlertRepository;
import com.vulnscan.core.repository.EuComplianceAlertSyncRunRepository;
import com.vulnscan.core.repository.EuComplianceSnapshotRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.notify.NotificationChannelService;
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
 * Wave 142 — EU compliance grade-drop alerts / digest lite.
 * Compares latest two Wave 135 snapshots; fans out digest cues via Wave 34 channels.
 * Not PagerDuty enterprise SaaS / not full SIEM alerting product.
 */
@Service
public class EuComplianceAlertService {

    public static final String CUE =
            "EU compliance grade-drop alerts lite — not PagerDuty enterprise SaaS / not full SIEM alerting product";

    public static final double SCORE_DROP_THRESHOLD = 5.0;

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final EuComplianceAlertRepository alertRepository;
    private final EuComplianceAlertSyncRunRepository syncRunRepository;
    private final EuComplianceSnapshotRepository snapshotRepository;
    private final AuditService auditService;
    private final NotificationChannelService notificationChannelService;

    public EuComplianceAlertService(EuComplianceAlertRepository alertRepository,
                                    EuComplianceAlertSyncRunRepository syncRunRepository,
                                    EuComplianceSnapshotRepository snapshotRepository,
                                    AuditService auditService,
                                    @Autowired(required = false) NotificationChannelService notificationChannelService) {
        this.alertRepository = alertRepository;
        this.syncRunRepository = syncRunRepository;
        this.snapshotRepository = snapshotRepository;
        this.auditService = auditService;
        this.notificationChannelService = notificationChannelService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listAlerts(UUID tenantId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuComplianceAlertEntity a : alertsFor(tenantId)) {
            if (st != null && !st.equals(a.getStatus())) continue;
            items.add(alertView(a));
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
        List<EuComplianceAlertEntity> all = alertsFor(tenantId);
        int open = 0, acked = 0, closed = 0;
        int gradeDrop = 0, scoreDrop = 0, moduleGap = 0;
        for (EuComplianceAlertEntity a : all) {
            switch (a.getStatus() == null ? "OPEN" : a.getStatus()) {
                case "ACKED" -> acked++;
                case "CLOSED" -> closed++;
                default -> open++;
            }
            switch (a.getAlertType() == null ? "" : a.getAlertType()) {
                case "GRADE_DROP" -> gradeDrop++;
                case "SCORE_DROP" -> scoreDrop++;
                case "MODULE_GAP" -> moduleGap++;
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
        out.put("moduleGap", moduleGap);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 142);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeedSnapshots = flag(body, "forceSeedSnapshots", false);

        EuComplianceSnapshotEntity current;
        EuComplianceSnapshotEntity previous;

        if (forceSeedSnapshots) {
            Instant now = Instant.now();
            previous = seedSnapshot(tenantId, 85.0, "B", "[]", now.minusSeconds(3600));
            current = seedSnapshot(tenantId, 74.0, "C", "[{\"code\":\"CRA\",\"status\":\"PARTIAL\"}]", now);
        } else {
            List<EuComplianceSnapshotEntity> snaps = snapshotsFor(tenantId);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", dryRun);
            out.put("mode", "evaluate");

            if (snaps.size() < 2) {
                out.put("evaluated", false);
                out.put("reason", "need at least 2 snapshots — run pull-mapped/snapshot or forceSeedSnapshots");
                out.put("snapshotCount", snaps.size());
                out.put("alertsCreated", 0);
                out.put("items", List.of());
                out.put("cue", CUE);
                return out;
            }
            current = snaps.get(0);
            previous = snaps.get(1);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "evaluate");
        List<Map<String, Object>> planned = planAlerts(previous, current);
        List<Map<String, Object>> created = new ArrayList<>();

        if (!dryRun) {
            for (Map<String, Object> p : planned) {
                EuComplianceAlertEntity entity = persistAlert(tenantId, p);
                created.add(alertView(entity));
            }
            recordRun(tenantId, "evaluate", false, created.size(), planned.size(),
                    "prev=" + previous.getGrade() + "/" + previous.getScorePercent()
                            + " cur=" + current.getGrade() + "/" + current.getScorePercent(), actor);
            auditService.record("EU_COMPLIANCE_ALERT_EVALUATE", actor, "EuComplianceAlert", null,
                    "created=" + created.size() + " prevGrade=" + previous.getGrade()
                            + " curGrade=" + current.getGrade(), tenantId);
        } else {
            created.addAll(planned);
        }

        out.put("evaluated", true);
        out.put("previousSnapshotId", previous.getId().toString());
        out.put("currentSnapshotId", current.getId().toString());
        out.put("previousGrade", previous.getGrade());
        out.put("currentGrade", current.getGrade());
        out.put("previousScore", previous.getScorePercent());
        out.put("currentScore", current.getScorePercent());
        out.put("alertsCreated", dryRun ? 0 : created.size());
        out.put("items", created);
        out.put("cue", dryRun ? "Evaluate dry-run — set dryRun:false to persist alerts" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> ack(UUID id, Map<String, Object> body, UUID tenantId, String actor) {
        EuComplianceAlertEntity a = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("alert not found"));
        if (tenantId != null && a.getTenantId() != null && !tenantId.equals(a.getTenantId())) {
            throw new IllegalArgumentException("alert not found");
        }
        if (!"OPEN".equals(a.getStatus())) {
            throw new IllegalArgumentException("alert is not OPEN");
        }
        a.setStatus("ACKED");
        if (body != null && body.get("note") != null) {
            String note = String.valueOf(body.get("note")).trim();
            if (!note.isBlank()) {
                a.setDetail(appendDetail(a.getDetail(), "acked: " + note));
            }
        }
        alertRepository.save(a);
        auditService.record("EU_COMPLIANCE_ALERT_ACK", actor, "EuComplianceAlert",
                id.toString(), "status=ACKED", tenantId);
        Map<String, Object> out = alertView(a);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> digest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<EuComplianceAlertEntity> open = openAlerts(tenantId);
        List<Map<String, Object>> alertItems = open.stream().map(EuComplianceAlertService::alertView).toList();

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("kind", "eu-compliance-alerts");
        payload.put("wave", 142);
        payload.put("openCount", open.size());
        payload.put("alerts", alertItems);
        payload.put("subject", "EU compliance grade-drop digest — " + open.size() + " open alert(s)");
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
            notify.put("event", "digest.eu-compliance");
            notify.put("plannedPayload", payload);
        } else {
            notify = new LinkedHashMap<>(notificationChannelService.fanOut("digest.eu-compliance", payload));
            notify.put("dryRun", false);
            notify.put("available", true);
            auditService.record("EU_COMPLIANCE_ALERT_DIGEST", actor, "EuComplianceAlert", null,
                    "open=" + open.size() + " sent=" + notify.getOrDefault("sent", 0), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("openCount", open.size());
        out.put("digest", payload);
        out.put("notify", notify);
        out.put("cue", dryRun
                ? "Digest dry-run (default) — set dryRun:false to fan-out digest.eu-compliance"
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
                EuComplianceAlertEntity entity = persistAlert(tenantId, s);
                created.add(alertView(entity));
            }
            recordRun(tenantId, forceSeed ? "alerts-forceSeed" : "alerts-sync", false,
                    created.size(), 0, "seeded=" + created.size(), actor);
            auditService.record("EU_COMPLIANCE_ALERT_SYNC", actor, "EuComplianceAlert", null,
                    "seeded=" + created.size(), tenantId);
        } else {
            created.addAll(seeds);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", forceSeed ? "alerts-forceSeed" : "alerts-sync");
        out.put("seeded", dryRun ? 0 : created.size());
        out.put("items", created);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to seed lab alerts" : CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<EuComplianceSnapshotEntity> snaps = snapshotsFor(tenantId);
        Map<String, Object> sum = summary(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("snapshotCount", snaps.size());
        out.put("canEvaluate", snaps.size() >= 2);
        out.put("openAlerts", sum.get("open"));
        out.put("totalAlerts", sum.get("total"));
        out.put("scoreDropThreshold", SCORE_DROP_THRESHOLD);
        out.put("notificationChannelsAvailable", notificationChannelService != null);
        out.put("gaps", buildGaps(snaps, sum));
        out.put("wave", 142);
        out.put("cue", CUE);
        return out;
    }

    // --- internals ---

    private List<Map<String, Object>> planAlerts(EuComplianceSnapshotEntity previous,
                                                   EuComplianceSnapshotEntity current) {
        List<Map<String, Object>> out = new ArrayList<>();
        String prevGrade = previous.getGrade();
        String curGrade = current.getGrade();
        double prevScore = previous.getScorePercent();
        double curScore = current.getScorePercent();

        if (gradeWorsened(prevGrade, curGrade)) {
            out.add(Map.of(
                    "alertType", "GRADE_DROP",
                    "previousGrade", prevGrade,
                    "currentGrade", curGrade,
                    "previousScore", prevScore,
                    "currentScore", curScore,
                    "detail", "Grade dropped from " + prevGrade + " to " + curGrade));
        }
        if (prevScore - curScore >= SCORE_DROP_THRESHOLD) {
            out.add(Map.of(
                    "alertType", "SCORE_DROP",
                    "previousGrade", prevGrade,
                    "currentGrade", curGrade,
                    "previousScore", prevScore,
                    "currentScore", curScore,
                    "detail", "Score dropped " + round(prevScore - curScore)
                            + " points (" + round(prevScore) + "% → " + round(curScore) + "%)"));
        }
        int prevGaps = gapCount(previous);
        int curGaps = gapCount(current);
        if (curGaps > prevGaps) {
            out.add(Map.of(
                    "alertType", "MODULE_GAP",
                    "previousGrade", prevGrade,
                    "currentGrade", curGrade,
                    "previousScore", prevScore,
                    "currentScore", curScore,
                    "detail", "Module gaps increased from " + prevGaps + " to " + curGaps));
        }
        return out;
    }

    private EuComplianceAlertEntity persistAlert(UUID tenantId, Map<String, Object> p) {
        EuComplianceAlertEntity e = new EuComplianceAlertEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setAlertType(String.valueOf(p.get("alertType")));
        e.setPreviousGrade(p.get("previousGrade") == null ? null : String.valueOf(p.get("previousGrade")));
        e.setCurrentGrade(p.get("currentGrade") == null ? null : String.valueOf(p.get("currentGrade")));
        e.setPreviousScore(numObj(p.get("previousScore")));
        e.setCurrentScore(numObj(p.get("currentScore")));
        e.setStatus("OPEN");
        e.setDetail(p.get("detail") == null ? null : String.valueOf(p.get("detail")));
        e.setCreatedAt(Instant.now());
        return alertRepository.save(e);
    }

    private EuComplianceSnapshotEntity seedSnapshot(UUID tenantId, double score, String grade,
                                                    String gapsJson, Instant createdAt) {
        EuComplianceSnapshotEntity snap = new EuComplianceSnapshotEntity();
        snap.setId(UUID.randomUUID());
        snap.setTenantId(tenantId);
        snap.setScorePercent(score);
        snap.setGrade(grade);
        snap.setSource("SEED");
        snap.setGapsJson(gapsJson);
        snap.setCreatedAt(createdAt);
        return snapshotRepository.save(snap);
    }

    private static List<Map<String, Object>> labAlerts() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(Map.of(
                "alertType", "GRADE_DROP",
                "previousGrade", "B",
                "currentGrade", "C",
                "previousScore", 85.0,
                "currentScore", 74.0,
                "detail", "Lab alert — grade dropped B→C after EU readiness regression"));
        out.add(Map.of(
                "alertType", "SCORE_DROP",
                "previousGrade", "B",
                "currentGrade", "C",
                "previousScore", 85.0,
                "currentScore", 74.0,
                "detail", "Lab alert — score dropped 11 points (85% → 74%)"));
        out.add(Map.of(
                "alertType", "MODULE_GAP",
                "previousGrade", "B",
                "currentGrade", "C",
                "previousScore", 85.0,
                "currentScore", 74.0,
                "detail", "Lab alert — CRA module gap opened"));
        return out;
    }

    private static boolean gradeWorsened(String previous, String current) {
        return gradeRank(current) < gradeRank(previous);
    }

    static int gradeRank(String grade) {
        if (grade == null) return 0;
        return switch (grade.trim().toUpperCase(Locale.ROOT)) {
            case "A" -> 5;
            case "B" -> 4;
            case "C" -> 3;
            case "D" -> 2;
            case "F" -> 1;
            default -> 0;
        };
    }

    private static int gapCount(EuComplianceSnapshotEntity snap) {
        if (snap.getGapsJson() == null || snap.getGapsJson().isBlank()) return 0;
        try {
            List<?> gaps = MAPPER.readValue(snap.getGapsJson(), new TypeReference<List<?>>() {});
            return gaps == null ? 0 : gaps.size();
        } catch (Exception e) {
            return 0;
        }
    }

    private List<EuComplianceAlertEntity> alertsFor(UUID tenantId) {
        return tenantId == null
                ? alertRepository.findAllByOrderByCreatedAtDesc()
                : alertRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<EuComplianceAlertEntity> openAlerts(UUID tenantId) {
        if (tenantId == null) {
            return alertsFor(null).stream().filter(a -> "OPEN".equals(a.getStatus())).toList();
        }
        return alertRepository.findByTenantIdAndStatusOrderByCreatedAtDesc(tenantId, "OPEN");
    }

    private List<EuComplianceSnapshotEntity> snapshotsFor(UUID tenantId) {
        return tenantId == null
                ? snapshotRepository.findAllByOrderByCreatedAtDesc()
                : snapshotRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int created, int evaluated,
                           String detail, String actor) {
        EuComplianceAlertSyncRunEntity run = new EuComplianceAlertSyncRunEntity();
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
        List<EuComplianceAlertSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuComplianceAlertSyncRunEntity r : runs) {
            out.add(runView(r));
            if (out.size() >= limit) break;
        }
        return out;
    }

    private static List<String> buildGaps(List<EuComplianceSnapshotEntity> snaps, Map<String, Object> sum) {
        List<String> gaps = new ArrayList<>();
        if (snaps.size() < 2) {
            gaps.add("Need ≥2 EU readiness snapshots before evaluate can compare grade/score");
        }
        if (intVal(sum.get("open")) > 0) {
            gaps.add("Open EU compliance alerts — run digest or ack");
        }
        return gaps;
    }

    private static Map<String, Object> alertView(EuComplianceAlertEntity a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.getId().toString());
        m.put("tenantId", a.getTenantId() == null ? null : a.getTenantId().toString());
        m.put("alertType", a.getAlertType());
        m.put("previousGrade", a.getPreviousGrade());
        m.put("currentGrade", a.getCurrentGrade());
        m.put("previousScore", a.getPreviousScore());
        m.put("currentScore", a.getCurrentScore());
        m.put("status", a.getStatus());
        m.put("detail", a.getDetail());
        m.put("createdAt", a.getCreatedAt() == null ? null : a.getCreatedAt().toString());
        return m;
    }

    private static Map<String, Object> runView(EuComplianceAlertSyncRunEntity r) {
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

    private static Double numObj(Object v) {
        if (v instanceof Number n) return n.doubleValue();
        if (v == null) return null;
        try {
            return Double.parseDouble(String.valueOf(v));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static double round(double v) {
        return Math.round(v * 10.0) / 10.0;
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
