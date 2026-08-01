package com.vulnscan.engine.baseline;

import com.vulnscan.core.entity.BaselineDriftAlertEntity;
import com.vulnscan.core.entity.ScanBaselineEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.BaselineDriftAlertRepository;
import com.vulnscan.core.repository.ScanBaselineRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.notify.NotificationChannelService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 58 — baseline drift thresholds + dry-run alerts (Sonar-style new/regressed).
 */
@Service
public class BaselineDriftService {

    private final BaselineDriftAlertRepository alertRepository;
    private final ScanBaselineRepository baselineRepository;
    private final ApplicationRepository applicationRepository;
    private final BaselineService baselineService;
    private final NotificationChannelService notificationChannelService;
    private final AuditService auditService;

    public BaselineDriftService(BaselineDriftAlertRepository alertRepository,
                                ScanBaselineRepository baselineRepository,
                                ApplicationRepository applicationRepository,
                                BaselineService baselineService,
                                NotificationChannelService notificationChannelService,
                                AuditService auditService) {
        this.alertRepository = alertRepository;
        this.baselineRepository = baselineRepository;
        this.applicationRepository = applicationRepository;
        this.baselineService = baselineService;
        this.notificationChannelService = notificationChannelService;
        this.auditService = auditService;
    }

    public Map<String, Object> drift(UUID applicationId, UUID scanId, UUID baselineId) {
        applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        ScanBaselineEntity baseline = resolveBaseline(applicationId, baselineId);
        Map<String, Object> cmp = baselineService.compare(baseline.getId(), scanId);
        Map<String, Object> out = new LinkedHashMap<>(cmp);
        out.put("applicationId", applicationId.toString());
        out.put("baselineName", baseline.getName());
        out.put("cue", "Baseline drift vs locked fingerprints — configure alerts via /baseline-drift/alerts");
        return out;
    }

    public Map<String, Object> getAlert(UUID applicationId) {
        return alertRepository.findFirstByApplicationIdOrderByUpdatedAtDesc(applicationId)
                .map(this::toAlertView)
                .orElseGet(() -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("applicationId", applicationId.toString());
                    m.put("configured", false);
                    m.put("enabled", false);
                    m.put("maxNew", 0);
                    m.put("maxRegressed", 0);
                    m.put("cue", "No drift alert configured — PUT /applications/{id}/baseline-drift/alerts");
                    return m;
                });
    }

    @Transactional
    public Map<String, Object> upsertAlert(UUID applicationId, Map<String, Object> body,
                                           String actor, UUID tenantId) {
        applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        BaselineDriftAlertEntity e = alertRepository.findFirstByApplicationIdOrderByUpdatedAtDesc(applicationId)
                .orElseGet(BaselineDriftAlertEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setApplicationId(applicationId);
        }
        if (body != null) {
            if (body.get("enabled") != null) {
                e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
            } else if (e.getLastStatus() == null) {
                e.setEnabled(true);
            }
            if (body.get("maxNew") != null) {
                e.setMaxNew(Math.max(0, Integer.parseInt(String.valueOf(body.get("maxNew")))));
            }
            if (body.get("maxRegressed") != null) {
                e.setMaxRegressed(Math.max(0, Integer.parseInt(String.valueOf(body.get("maxRegressed")))));
            }
            if (body.get("baselineId") != null && !String.valueOf(body.get("baselineId")).isBlank()) {
                UUID bid = UUID.fromString(String.valueOf(body.get("baselineId")));
                ScanBaselineEntity b = baselineRepository.findById(bid)
                        .orElseThrow(() -> new IllegalArgumentException("Baseline not found"));
                if (!applicationId.equals(b.getApplicationId())) {
                    throw new IllegalArgumentException("Baseline does not belong to application");
                }
                e.setBaselineId(bid);
            }
        }
        e.setTenantId(tenantId);
        e.setUpdatedBy(actor);
        e.setUpdatedAt(Instant.now());
        alertRepository.save(e);
        auditService.record("BASELINE_DRIFT_ALERT_UPSERTED", actor, "BaselineDriftAlert",
                e.getId().toString(), "app=" + applicationId + " maxNew=" + e.getMaxNew()
                        + " maxRegressed=" + e.getMaxRegressed(), tenantId);
        Map<String, Object> out = toAlertView(e);
        out.put("cue", "Drift alert thresholds saved — POST …/baseline-drift/check (dryRun default)");
        return out;
    }

    public Map<String, Object> summary(UUID applicationId) {
        Map<String, Object> alert = getAlert(applicationId);
        List<ScanBaselineEntity> baselines =
                baselineRepository.findByApplicationIdOrderByCreatedAtDesc(applicationId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", applicationId.toString());
        out.put("baselineCount", baselines.size());
        out.put("latestBaseline", baselines.isEmpty() ? null : Map.of(
                "id", baselines.get(0).getId().toString(),
                "name", baselines.get(0).getName() == null ? "" : baselines.get(0).getName(),
                "findingCount", baselines.get(0).getFindingCount()));
        out.put("alert", alert);
        out.put("cue", "Baseline drift summary — compare + alert thresholds");
        return out;
    }

    @Transactional
    public Map<String, Object> check(UUID applicationId, UUID scanId, boolean dryRun,
                                     String actor, UUID tenantId) {
        BaselineDriftAlertEntity alert = alertRepository
                .findFirstByApplicationIdOrderByUpdatedAtDesc(applicationId)
                .orElseThrow(() -> new IllegalArgumentException(
                        "No drift alert configured — PUT /applications/{id}/baseline-drift/alerts first"));
        Map<String, Object> drift = drift(applicationId, scanId, alert.getBaselineId());
        int neu = intVal(drift.get("new"));
        int regressed = intVal(drift.get("regressed"));
        boolean breached = neu > alert.getMaxNew() || regressed > alert.getMaxRegressed();
        String status = breached ? "BREACHED" : "OK";

        alert.setLastNew(neu);
        alert.setLastRegressed(regressed);
        alert.setLastStatus(status);
        if (breached) {
            alert.setLastFiredAt(Instant.now());
        }
        alert.setUpdatedAt(Instant.now());
        alertRepository.save(alert);

        Map<String, Object> notify = Map.of("dryRun", true, "sent", 0);
        if (breached && alert.isEnabled()) {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("event", "baseline.drift");
            payload.put("applicationId", applicationId.toString());
            payload.put("scanId", scanId.toString());
            payload.put("baselineId", drift.get("baselineId"));
            payload.put("new", neu);
            payload.put("regressed", regressed);
            payload.put("maxNew", alert.getMaxNew());
            payload.put("maxRegressed", alert.getMaxRegressed());
            payload.put("status", status);
            payload.put("actor", actor);
            if (dryRun) {
                notify = Map.of("dryRun", true, "wouldFanOut", true, "event", "baseline.drift");
            } else {
                notify = notificationChannelService.fanOut("baseline.drift", payload);
                notify = new LinkedHashMap<>(notify);
                notify.put("dryRun", false);
            }
        }

        auditService.record("BASELINE_DRIFT_CHECK", actor, "BaselineDriftAlert",
                alert.getId().toString(), status + " new=" + neu + " regressed=" + regressed
                        + " dryRun=" + dryRun, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", applicationId.toString());
        out.put("scanId", scanId.toString());
        out.put("status", status);
        out.put("breached", breached);
        out.put("new", neu);
        out.put("regressed", regressed);
        out.put("maxNew", alert.getMaxNew());
        out.put("maxRegressed", alert.getMaxRegressed());
        out.put("baselineId", drift.get("baselineId"));
        out.put("passed", drift.get("passed"));
        out.put("dryRun", dryRun);
        out.put("notify", notify);
        out.put("alert", toAlertView(alert));
        out.put("cue", dryRun
                ? "Drift check dry-run — set dryRun:false to fan-out baseline.drift"
                : "Drift check completed");
        return out;
    }

    private ScanBaselineEntity resolveBaseline(UUID applicationId, UUID baselineId) {
        if (baselineId != null) {
            ScanBaselineEntity b = baselineRepository.findById(baselineId)
                    .orElseThrow(() -> new IllegalArgumentException("Baseline not found"));
            if (!applicationId.equals(b.getApplicationId())) {
                throw new IllegalArgumentException("Baseline does not belong to application");
            }
            return b;
        }
        List<ScanBaselineEntity> list =
                baselineRepository.findByApplicationIdOrderByCreatedAtDesc(applicationId);
        if (list.isEmpty()) {
            throw new IllegalArgumentException("No baseline locked for application");
        }
        return list.get(0);
    }

    private Map<String, Object> toAlertView(BaselineDriftAlertEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("applicationId", e.getApplicationId().toString());
        m.put("baselineId", e.getBaselineId() == null ? null : e.getBaselineId().toString());
        m.put("configured", true);
        m.put("enabled", e.isEnabled());
        m.put("maxNew", e.getMaxNew());
        m.put("maxRegressed", e.getMaxRegressed());
        m.put("lastStatus", e.getLastStatus());
        m.put("lastNew", e.getLastNew());
        m.put("lastRegressed", e.getLastRegressed());
        m.put("lastFiredAt", e.getLastFiredAt() == null ? null : e.getLastFiredAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        m.put("updatedBy", e.getUpdatedBy());
        return m;
    }

    private static int intVal(Object o) {
        if (o == null) return 0;
        if (o instanceof Number n) return n.intValue();
        try {
            return Integer.parseInt(String.valueOf(o));
        } catch (Exception e) {
            return 0;
        }
    }
}
