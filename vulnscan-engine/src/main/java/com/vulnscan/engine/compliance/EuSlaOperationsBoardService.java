package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuSlaBoardSnapshotEntity;
import com.vulnscan.core.repository.EuSlaBoardSnapshotRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 168 — continuous EU SLA operations board lite.
 * Assembles null-safe CVD/NIS2 SLA + support watches + EU alerts + CVD triage spam counts.
 * Not GRC CCM SaaS / not PagerDuty enterprise.
 */
@Service
public class EuSlaOperationsBoardService {

    public static final String CUE =
            "Continuous EU SLA operations board lite — not GRC CCM SaaS / not PagerDuty enterprise";

    private final EuSlaBoardSnapshotRepository snapshotRepository;
    private final AuditService auditService;
    private final ObjectProvider<CvdDisclosureService> cvdServiceProvider;
    private final ObjectProvider<Nis2IncidentNotificationService> nis2ServiceProvider;
    private final ObjectProvider<CraSupportPeriodWatchService> supportWatchProvider;
    private final ObjectProvider<EuComplianceAlertService> alertServiceProvider;
    private final ObjectProvider<CvdIntakeTriageService> triageServiceProvider;
    private final ObjectProvider<EuSlaBoardAlertService> slaBoardAlertProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public EuSlaOperationsBoardService(EuSlaBoardSnapshotRepository snapshotRepository,
                                         AuditService auditService,
                                         @Autowired(required = false) ObjectProvider<CvdDisclosureService> cvdServiceProvider,
                                         @Autowired(required = false) ObjectProvider<Nis2IncidentNotificationService> nis2ServiceProvider,
                                         ObjectProvider<CraSupportPeriodWatchService> supportWatchProvider,
                                         ObjectProvider<EuComplianceAlertService> alertServiceProvider,
                                         ObjectProvider<CvdIntakeTriageService> triageServiceProvider,
                                         ObjectProvider<EuSlaBoardAlertService> slaBoardAlertProvider) {
        this.snapshotRepository = snapshotRepository;
        this.auditService = auditService;
        this.cvdServiceProvider = cvdServiceProvider;
        this.nis2ServiceProvider = nis2ServiceProvider;
        this.supportWatchProvider = supportWatchProvider;
        this.alertServiceProvider = alertServiceProvider;
        this.triageServiceProvider = triageServiceProvider;
        this.slaBoardAlertProvider = slaBoardAlertProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listBoard(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuSlaBoardSnapshotEntity s : snapshotsFor(tenantId)) {
            items.add(snapshotView(s));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 168);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuSlaBoardSnapshotEntity> all = snapshotsFor(tenantId);
        EuSlaBoardSnapshotEntity latest = all.isEmpty() ? null : all.get(0);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("snapshots", all.size());
        if (latest != null) {
            out.put("latestScoreCue", latest.getScoreCue());
            out.put("latestCreatedAt", latest.getCreatedAt().toString());
            out.put("latestOpenCounts", parseJson(latest.getOpenCountsJson()));
        }
        out.put("wave", 168);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        Map<String, Object> board = assembleBoard(tenantId, false);
        Map<String, Object> counts = countsFromBoard(board);
        int totalOpen = sumOpenCounts(counts);
        List<String> gaps = new ArrayList<>();
        if (intVal(counts.get("cvdTriageOverdue")) > 0) {
            gaps.add("CVD triage SLA overdue — review CVD cases");
        }
        if (intVal(counts.get("nis2NotificationOverdue")) > 0) {
            gaps.add("NIS2 notification SLA overdue — review incidents");
        }
        if (intVal(counts.get("supportWatchesOpen")) > 0) {
            gaps.add("Open CRA support-period watches");
        }
        if (intVal(counts.get("euAlertsOpen")) > 0) {
            gaps.add("Open EU compliance grade alerts");
        }
        if (intVal(counts.get("cvdTriageSpam")) > 0) {
            gaps.add("CVD intake triage spam submissions pending review");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scoreCue", board.get("scoreCue"));
        out.put("totalOpen", totalOpen);
        out.put("openCounts", counts);
        out.put("gaps", gaps);
        out.put("gapCount", gaps.size());
        out.put("canRefresh", true);
        out.put("wave", 168);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> refresh(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        if (forceSeed && !dryRun) {
            evaluateDependencies(tenantId, actor);
        }

        Map<String, Object> board = assembleBoard(tenantId, dryRun);
        Map<String, Object> counts = countsFromBoard(board);
        String scoreCue = String.valueOf(board.get("scoreCue"));

        EuSlaBoardSnapshotEntity saved = null;
        if (!dryRun) {
            Instant now = Instant.now();
            saved = new EuSlaBoardSnapshotEntity();
            saved.setId(UUID.randomUUID());
            saved.setTenantId(tenantId);
            saved.setScoreCue(scoreCue);
            saved.setOpenCountsJson(writeJson(counts));
            saved.setDetailJson(writeJson(board));
            saved.setCreatedAt(now);
            snapshotRepository.save(saved);
            auditService.record("EU_SLA_BOARD_REFRESH", actor, "EuSlaBoardSnapshot",
                    saved.getId().toString(), "scoreCue=" + scoreCue, tenantId);
            EuSlaBoardAlertService slaAlerts = ifAvailable(slaBoardAlertProvider);
            if (slaAlerts != null) {
                try {
                    slaAlerts.boardRefreshHook(tenantId, actor);
                } catch (Exception ignored) { }
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("scoreCue", scoreCue);
        out.put("openCounts", counts);
        out.put("board", board);
        out.put("snapshots", dryRun ? snapshotsFor(tenantId).size() : snapshotsFor(tenantId).size());
        if (saved != null) {
            out.put("snapshotId", saved.getId().toString());
        }
        out.put("wave", 168);
        out.put("cue", dryRun ? "Refresh dry-run — set dryRun:false to persist SLA board snapshot" : CUE);
        return out;
    }

    /** Null-safe hook for ContinuousEuComplianceService after run. */
    public Map<String, Object> continuousHook(UUID tenantId, String actor) {
        try {
            return refresh(Map.of("forceSeed", false, "dryRun", false), tenantId, actor);
        } catch (Exception ex) {
            return Map.of("ok", false, "error", ex.getMessage(), "wave", 168);
        }
    }

    private static <T> T ifAvailable(ObjectProvider<T> provider) {
        return provider == null ? null : provider.getIfAvailable();
    }

    private void evaluateDependencies(UUID tenantId, String actor) {
        CvdDisclosureService cvd = ifAvailable(cvdServiceProvider);
        if (cvd != null) {
            try {
                cvd.evaluateSla(Map.of("dryRun", false), tenantId, actor);
            } catch (Exception ignored) { }
        }
        Nis2IncidentNotificationService nis2 = ifAvailable(nis2ServiceProvider);
        if (nis2 != null) {
            try {
                nis2.evaluateSla(Map.of("dryRun", false), tenantId, actor);
            } catch (Exception ignored) { }
        }
        CraSupportPeriodWatchService sw = ifAvailable(supportWatchProvider);
        if (sw != null) {
            try {
                sw.evaluate(Map.of("dryRun", false), tenantId, actor);
            } catch (Exception ignored) { }
        }
        EuComplianceAlertService alerts = ifAvailable(alertServiceProvider);
        if (alerts != null) {
            try {
                alerts.evaluate(Map.of("dryRun", false), tenantId, actor);
            } catch (Exception ignored) { }
        }
        CvdIntakeTriageService triage = ifAvailable(triageServiceProvider);
        if (triage != null) {
            try {
                triage.evaluate(Map.of("dryRun", false), tenantId, actor);
            } catch (Exception ignored) { }
        }
    }

    private Map<String, Object> assembleBoard(UUID tenantId, boolean dryRun) {
        Map<String, Object> board = new LinkedHashMap<>();
        board.put("wave", 168);
        board.put("dryRun", dryRun);
        board.put("assembledAt", Instant.now().toString());

        Map<String, Object> cvdSla = safeMap(() -> {
            CvdDisclosureService svc = ifAvailable(cvdServiceProvider);
            return svc != null ? svc.summary(tenantId) : Map.of();
        });
        board.put("cvdSla", cvdSla);

        Map<String, Object> nis2Sla = safeMap(() -> {
            Nis2IncidentNotificationService svc = ifAvailable(nis2ServiceProvider);
            return svc != null ? svc.summary(tenantId) : Map.of();
        });
        board.put("nis2Sla", nis2Sla);

        Map<String, Object> supportWatch = safeMap(() -> {
            CraSupportPeriodWatchService svc = ifAvailable(supportWatchProvider);
            return svc != null ? svc.summary(tenantId) : Map.of();
        });
        board.put("supportWatch", supportWatch);

        Map<String, Object> euAlerts = safeMap(() -> {
            EuComplianceAlertService svc = ifAvailable(alertServiceProvider);
            return svc != null ? svc.summary(tenantId) : Map.of();
        });
        board.put("euAlerts", euAlerts);

        Map<String, Object> cvdTriage = safeMap(() -> {
            CvdIntakeTriageService svc = ifAvailable(triageServiceProvider);
            return svc != null ? svc.summary(tenantId) : Map.of();
        });
        board.put("cvdTriage", cvdTriage);

        Map<String, Object> counts = countsFromBoard(board);
        int totalOpen = sumOpenCounts(counts);
        String scoreCue = totalOpen == 0 ? "GREEN" : totalOpen <= 3 ? "AMBER" : "RED";
        board.put("openCounts", counts);
        board.put("scoreCue", scoreCue);
        board.put("cue", CUE);
        return board;
    }

    private static Map<String, Object> countsFromBoard(Map<String, Object> board) {
        Map<String, Object> cvdSla = mapOrEmpty(board.get("cvdSla"));
        Map<String, Object> nis2Sla = mapOrEmpty(board.get("nis2Sla"));
        Map<String, Object> supportWatch = mapOrEmpty(board.get("supportWatch"));
        Map<String, Object> euAlerts = mapOrEmpty(board.get("euAlerts"));
        Map<String, Object> cvdTriage = mapOrEmpty(board.get("cvdTriage"));

        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("cvdOpen", intVal(cvdSla.get("open")));
        counts.put("cvdTriageOverdue", intVal(cvdSla.get("triageOverdue")));
        counts.put("cvdFixOverdue", intVal(cvdSla.get("fixOverdue")));
        counts.put("nis2Open", intVal(nis2Sla.get("open")));
        counts.put("nis2EarlyWarningOverdue", intVal(nis2Sla.get("overdueEarlyWarning")));
        counts.put("nis2NotificationOverdue", intVal(nis2Sla.get("overdueNotification")));
        counts.put("supportWatchesOpen", intVal(supportWatch.get("open")));
        counts.put("euAlertsOpen", intVal(euAlerts.get("open")));
        counts.put("cvdTriageSpam", intVal(cvdTriage.get("spam")));
        counts.put("cvdTriagePending", intVal(cvdTriage.get("pending")));
        return counts;
    }

    private static int sumOpenCounts(Map<String, Object> counts) {
        return intVal(counts.get("cvdTriageOverdue"))
                + intVal(counts.get("cvdFixOverdue"))
                + intVal(counts.get("nis2EarlyWarningOverdue"))
                + intVal(counts.get("nis2NotificationOverdue"))
                + intVal(counts.get("supportWatchesOpen"))
                + intVal(counts.get("euAlertsOpen"))
                + intVal(counts.get("cvdTriageSpam"));
    }

    private List<EuSlaBoardSnapshotEntity> snapshotsFor(UUID tenantId) {
        return tenantId == null
                ? snapshotRepository.findAllByOrderByCreatedAtDesc()
                : snapshotRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private static Map<String, Object> snapshotView(EuSlaBoardSnapshotEntity s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.getId().toString());
        m.put("scoreCue", s.getScoreCue());
        m.put("openCounts", parseJsonStatic(s.getOpenCountsJson()));
        m.put("createdAt", s.getCreatedAt() == null ? null : s.getCreatedAt().toString());
        return m;
    }

    private Map<String, Object> parseJson(String json) {
        return parseJsonStatic(json);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parseJsonStatic(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return new ObjectMapper().readValue(json, Map.class);
        } catch (JsonProcessingException e) {
            return Map.of();
        }
    }

    private String writeJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            return "{}";
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> mapOrEmpty(Object o) {
        return o instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    private static Map<String, Object> safeMap(java.util.function.Supplier<Map<String, Object>> fn) {
        try {
            Map<String, Object> m = fn.get();
            return m == null ? Map.of() : m;
        } catch (Exception e) {
            return Map.of("error", e.getMessage());
        }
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
