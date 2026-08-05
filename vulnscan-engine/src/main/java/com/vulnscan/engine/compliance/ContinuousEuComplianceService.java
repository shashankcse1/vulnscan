package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.EuComplianceDetectRunEntity;
import com.vulnscan.core.repository.EuComplianceDetectRunRepository;
import com.vulnscan.engine.audit.AuditService;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Wave 140 — continuous EU compliance detect lite: schedule/env-driven refresh of EU readiness
 * plus optional NIS2/CVD SLA evaluate + snapshot. Operationalizes Waves 135/133/138.
 * Not GRC automation SaaS / not continuous control monitoring (CCM) product parity.
 */
@Service
public class ContinuousEuComplianceService {

    private static final Logger log = LoggerFactory.getLogger(ContinuousEuComplianceService.class);

    public static final String CUE =
            "Continuous EU compliance detect lite — not GRC automation SaaS / not CCM product parity";

    private final EuComplianceReadinessService readinessService;
    private final EuComplianceDetectRunRepository detectRunRepository;
    private final AuditService auditService;
    private final CvdDisclosureService cvdDisclosureService;
    private final Nis2IncidentNotificationService nis2IncidentNotificationService;
    private final ObjectProvider<EuComplianceAlertService> alertServiceProvider;
    private final ObjectProvider<CraSupportPeriodWatchService> supportWatchServiceProvider;
    private final ObjectProvider<CraSupportWatchDigestDeepenService> supportWatchDigestDeepenProvider;
    private final ObjectProvider<EuSlaOperationsBoardService> slaBoardServiceProvider;
    private final AtomicBoolean armed = new AtomicBoolean(false);
    private final AtomicReference<Map<String, Object>> lastRun = new AtomicReference<>(Map.of());

    @Value("${vulnscan.continuous.eu:}")
    private String continuousEuProperty = "";

    public ContinuousEuComplianceService(EuComplianceReadinessService readinessService,
                                           EuComplianceDetectRunRepository detectRunRepository,
                                           AuditService auditService,
                                           @Autowired(required = false) CvdDisclosureService cvdDisclosureService,
                                           @Autowired(required = false) Nis2IncidentNotificationService nis2IncidentNotificationService,
                                           ObjectProvider<EuComplianceAlertService> alertServiceProvider,
                                           ObjectProvider<CraSupportPeriodWatchService> supportWatchServiceProvider,
                                           ObjectProvider<CraSupportWatchDigestDeepenService> supportWatchDigestDeepenProvider,
                                           ObjectProvider<EuSlaOperationsBoardService> slaBoardServiceProvider) {
        this.readinessService = readinessService;
        this.detectRunRepository = detectRunRepository;
        this.auditService = auditService;
        this.cvdDisclosureService = cvdDisclosureService;
        this.nis2IncidentNotificationService = nis2IncidentNotificationService;
        this.alertServiceProvider = alertServiceProvider;
        this.supportWatchServiceProvider = supportWatchServiceProvider;
        this.supportWatchDigestDeepenProvider = supportWatchDigestDeepenProvider;
        this.slaBoardServiceProvider = slaBoardServiceProvider;
    }

    @PostConstruct
    public void bootstrap() {
        String v = firstNonBlank(continuousEuProperty,
                System.getenv().getOrDefault("VULNSCAN_CONTINUOUS_EU", ""));
        if (v.isBlank() || "false".equalsIgnoreCase(v) || "0".equals(v)) {
            return;
        }
        armed.set(true);
        log.info("Continuous EU compliance armed (interval=vulnscan.continuous.eu-ms)");
    }

    /** Default 12h; override with {@code vulnscan.continuous.eu-ms} or {@code VULNSCAN_CONTINUOUS_EU_MS}. */
    @Scheduled(fixedDelayString = "${vulnscan.continuous.eu-ms:43200000}")
    public void tick() {
        if (!armed.get()) return;
        run(false, null, "system");
    }

    @Transactional
    public Map<String, Object> run(boolean dryRun, UUID tenantId, String actor) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "eu-continuous");
        out.put("cue", CUE);
        List<String> modulesTouched = new ArrayList<>();

        try {
            Map<String, Object> pullBody = Map.of("forceSeed", false, "dryRun", dryRun);
            Map<String, Object> pull = readinessService.pullMapped(pullBody, tenantId, actor);
            out.put("pullMapped", summarizePull(pull));

            Object syncResults = pull.get("sync");
            if (syncResults instanceof Map<?, ?> syncMap) {
                Object moduleResults = syncMap.get("moduleResults");
                if (moduleResults instanceof Map<?, ?> mr) {
                    for (Object key : mr.keySet()) {
                        modulesTouched.add(String.valueOf(key));
                    }
                }
            }

            Map<String, Object> cvdSla = null;
            if (cvdDisclosureService != null) {
                cvdSla = cvdDisclosureService.evaluateSla(Map.of("dryRun", dryRun), tenantId, actor);
                out.put("cvdSla", summarizeSla(cvdSla));
                modulesTouched.add("CVD_SLA");
            }

            Map<String, Object> nis2Sla = null;
            if (nis2IncidentNotificationService != null) {
                nis2Sla = nis2IncidentNotificationService.evaluateSla(Map.of("dryRun", dryRun), tenantId, actor);
                out.put("nis2Sla", summarizeSla(nis2Sla));
                modulesTouched.add("NIS2_SLA");
            }

            @SuppressWarnings("unchecked")
            Map<String, Object> readiness = pull.get("readiness") instanceof Map<?, ?> r
                    ? (Map<String, Object>) r : readinessService.readiness(tenantId);
            out.put("readiness", Map.of(
                    "scorePercent", readiness.get("scorePercent"),
                    "grade", readiness.get("grade"),
                    "gapCount", readiness.get("gapCount")));

            UUID snapshotId = extractSnapshotId(pull.get("snapshot"));
            double score = num(readiness, "scorePercent");
            String grade = String.valueOf(readiness.get("grade"));
            String modulesCsv = String.join(",", modulesTouched);

            EuComplianceDetectRunEntity run = new EuComplianceDetectRunEntity();
            run.setId(UUID.randomUUID());
            run.setTenantId(tenantId);
            run.setMode("eu-continuous");
            run.setDryRun(dryRun);
            run.setModulesTouched(modulesCsv);
            run.setSnapshotId(snapshotId);
            run.setScorePercent(score);
            run.setGrade(grade);
            run.setDetail(buildDetail(modulesCsv, cvdSla, nis2Sla));
            run.setActor(actor);
            run.setCreatedAt(Instant.now());

            if (!dryRun) {
                detectRunRepository.save(run);
                auditService.record("EU_COMPLIANCE_CONTINUOUS_RUN", actor, "EuComplianceDetectRun",
                        run.getId().toString(),
                        "score=" + score + " grade=" + grade + " modules=" + modulesCsv, tenantId);
            }

            Map<String, Object> alertEvaluate = null;
            if (!dryRun && snapshotId != null) {
                EuComplianceAlertService alertSvc = alertServiceProvider.getIfAvailable();
                if (alertSvc != null) {
                    try {
                        alertEvaluate = alertSvc.evaluate(Map.of("dryRun", false), tenantId, actor);
                    } catch (Exception ex) {
                        log.warn("EU alert evaluate after continuous run failed: {}", ex.getMessage());
                        alertEvaluate = Map.of("ok", false, "error", ex.getMessage());
                    }
                }
            }
            if (alertEvaluate != null) {
                out.put("alertEvaluate", Map.of(
                        "evaluated", alertEvaluate.getOrDefault("evaluated", false),
                        "alertsCreated", alertEvaluate.getOrDefault("alertsCreated", 0)));
            }

            Map<String, Object> supportWatchEvaluate = null;
            if (!dryRun) {
                CraSupportPeriodWatchService supportWatchSvc = supportWatchServiceProvider.getIfAvailable();
                if (supportWatchSvc != null) {
                    try {
                        supportWatchEvaluate = supportWatchSvc.evaluate(Map.of("dryRun", false), tenantId, actor);
                    } catch (Exception ex) {
                        log.warn("CRA support watch evaluate after continuous run failed: {}", ex.getMessage());
                        supportWatchEvaluate = Map.of("ok", false, "error", ex.getMessage());
                    }
                }
            }
            if (supportWatchEvaluate != null) {
                out.put("supportWatchEvaluate", Map.of(
                        "watchesCreated", supportWatchEvaluate.getOrDefault("watchesCreated", 0),
                        "productsScanned", supportWatchEvaluate.getOrDefault("productsScanned", 0)));
            }

            Map<String, Object> supportWatchDigestDeepen = null;
            if (!dryRun) {
                CraSupportWatchDigestDeepenService digestDeepen = supportWatchDigestDeepenProvider.getIfAvailable();
                if (digestDeepen != null) {
                    try {
                        supportWatchDigestDeepen = digestDeepen.continuousHook(
                                Map.of("dryRun", false, "includeDigest", true), tenantId, actor);
                    } catch (Exception ex) {
                        log.warn("CRA support-watch digest deepen hook failed: {}", ex.getMessage());
                        supportWatchDigestDeepen = Map.of("ok", false, "error", ex.getMessage());
                    }
                }
            }
            if (supportWatchDigestDeepen != null) {
                out.put("supportWatchDigestDeepen", Map.of(
                        "digestSent", extractNestedInt(supportWatchDigestDeepen, "digest", "sent"),
                        "watchesCreated", extractNestedInt(supportWatchDigestDeepen, "evaluate", "watchesCreated")));
            }

            Map<String, Object> slaBoardRefresh = null;
            if (!dryRun) {
                EuSlaOperationsBoardService slaBoard = slaBoardServiceProvider.getIfAvailable();
                if (slaBoard != null) {
                    try {
                        slaBoardRefresh = slaBoard.continuousHook(tenantId, actor);
                    } catch (Exception ex) {
                        log.warn("EU SLA board hook after continuous run failed: {}", ex.getMessage());
                        slaBoardRefresh = Map.of("ok", false, "error", ex.getMessage());
                    }
                }
            }
            if (slaBoardRefresh != null) {
                out.put("slaBoardRefresh", Map.of(
                        "scoreCue", slaBoardRefresh.getOrDefault("scoreCue", "—"),
                        "snapshotId", slaBoardRefresh.getOrDefault("snapshotId", null)));
            }

            out.put("runId", dryRun ? null : run.getId().toString());
            out.put("snapshotId", snapshotId == null ? null : snapshotId.toString());
            out.put("modulesTouched", modulesCsv);
            out.put("scorePercent", score);
            out.put("grade", grade);
            out.put("ok", true);
            out.put("at", Instant.now().toString());
            lastRun.set(out);
            log.info("Continuous EU compliance run completed (dryRun={}, score={} grade={})", dryRun, score, grade);
        } catch (Exception e) {
            out.put("ok", false);
            out.put("error", e.getMessage());
            out.put("at", Instant.now().toString());
            lastRun.set(out);
            log.warn("Continuous EU compliance run failed: {}", e.getMessage());
            auditService.record("EU_COMPLIANCE_CONTINUOUS_RUN_FAILED", actor, "EuComplianceDetectRun",
                    "failed", e.getMessage(), tenantId);
        }
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listRuns(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<EuComplianceDetectRunEntity> runs = tenantId == null
                ? detectRunRepository.findAllByOrderByCreatedAtDesc()
                : detectRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuComplianceDetectRunEntity r : runs) {
            items.add(runView(r));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    public boolean isArmed() {
        return armed.get();
    }

    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("armed", armed.get());
        m.put("env", System.getenv().getOrDefault("VULNSCAN_CONTINUOUS_EU", ""));
        m.put("property", continuousEuProperty == null ? "" : continuousEuProperty);
        m.put("lastRun", lastRun.get());
        m.put("cue", CUE);
        m.put("wave", 140);
        return m;
    }

    void armForTests() {
        armed.set(true);
    }

    private static Map<String, Object> summarizePull(Map<String, Object> pull) {
        Map<String, Object> m = new LinkedHashMap<>();
        Object sync = pull.get("sync");
        if (sync instanceof Map<?, ?> syncMap) {
            m.put("modulesSynced", syncMap.get("modulesSynced"));
        }
        Object snap = pull.get("snapshot");
        if (snap instanceof Map<?, ?> snapMap) {
            m.put("snapshotId", snapMap.get("id"));
            m.put("persisted", snapMap.get("persisted"));
        }
        return m;
    }

    private static Map<String, Object> summarizeSla(Map<String, Object> sla) {
        if (sla == null) return Map.of();
        Map<String, Object> m = new LinkedHashMap<>();
        if (sla.get("evaluated") != null) m.put("evaluated", sla.get("evaluated"));
        if (sla.get("eventsAdded") != null) m.put("eventsAdded", sla.get("eventsAdded"));
        if (sla.get("triageOverdue") != null) m.put("triageOverdue", sla.get("triageOverdue"));
        if (sla.get("fixOverdue") != null) m.put("fixOverdue", sla.get("fixOverdue"));
        if (sla.get("earlyWarningOverdue") != null) m.put("earlyWarningOverdue", sla.get("earlyWarningOverdue"));
        if (sla.get("notificationOverdue") != null) m.put("notificationOverdue", sla.get("notificationOverdue"));
        if (sla.get("finalReportOverdue") != null) m.put("finalReportOverdue", sla.get("finalReportOverdue"));
        return m;
    }

    private static UUID extractSnapshotId(Object snap) {
        if (!(snap instanceof Map<?, ?> snapMap)) return null;
        Object id = snapMap.get("id");
        if (id == null) return null;
        try {
            return UUID.fromString(String.valueOf(id));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String buildDetail(String modules, Map<String, Object> cvdSla, Map<String, Object> nis2Sla) {
        StringBuilder sb = new StringBuilder("modules=").append(modules);
        if (cvdSla != null) {
            if (cvdSla.get("triageOverdue") != null) sb.append(" cvdTriageOverdue=").append(cvdSla.get("triageOverdue"));
            if (cvdSla.get("fixOverdue") != null) sb.append(" cvdFixOverdue=").append(cvdSla.get("fixOverdue"));
        }
        if (nis2Sla != null) {
            if (nis2Sla.get("earlyWarningOverdue") != null) {
                sb.append(" nis2EarlyOverdue=").append(nis2Sla.get("earlyWarningOverdue"));
            }
            if (nis2Sla.get("notificationOverdue") != null) {
                sb.append(" nis2NotifyOverdue=").append(nis2Sla.get("notificationOverdue"));
            }
        }
        String s = sb.toString();
        return s.length() > 1024 ? s.substring(0, 1021) + "..." : s;
    }

    private static Map<String, Object> runView(EuComplianceDetectRunEntity r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId().toString());
        m.put("tenantId", r.getTenantId() == null ? null : r.getTenantId().toString());
        m.put("mode", r.getMode());
        m.put("dryRun", r.isDryRun());
        m.put("modulesTouched", r.getModulesTouched());
        m.put("snapshotId", r.getSnapshotId() == null ? null : r.getSnapshotId().toString());
        m.put("scorePercent", r.getScorePercent());
        m.put("grade", r.getGrade());
        m.put("detail", r.getDetail());
        m.put("actor", r.getActor());
        m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
        return m;
    }

    private static double num(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (v instanceof Number n) return n.doubleValue();
        if (v == null) return 0.0;
        try {
            return Double.parseDouble(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0.0;
        }
    }

    private static int extractNestedInt(Map<String, Object> root, String outer, String inner) {
        Object o = root.get(outer);
        if (!(o instanceof Map<?, ?> m)) return 0;
        Object v = m.get(inner);
        if (v instanceof Number n) return n.intValue();
        return 0;
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) return a.trim();
        if (b != null && !b.isBlank()) return b.trim();
        return "";
    }
}
