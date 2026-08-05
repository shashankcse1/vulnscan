package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ScheduleEntity;
import com.vulnscan.engine.compliance.ContinuousEuComplianceService;
import com.vulnscan.engine.edr.ContinuousEdrService;
import com.vulnscan.engine.sbom.ContinuousSbomService;
import com.vulnscan.engine.schedule.ScheduleService;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Optional continuous CNAPP refresh when VULNSCAN_CONTINUOUS_CLOUD is set
 * (e.g. aws:us-east-1 or azure / gcp:project).
 * Inventory scan auto-enriches graph + code-to-cloud; also schedules agentless/DSPM/CIEM/K8s.
 * Additional env: VULNSCAN_CONTINUOUS_IAC, VULNSCAN_CONTINUOUS_CLOUD_ZT, VULNSCAN_CONTINUOUS_AGENT_GAP.
 */
@Service
public class ContinuousCnappService {

    private static final Logger log = LoggerFactory.getLogger(ContinuousCnappService.class);

    private static final List<String> ENV_VARS = List.of(
            "VULNSCAN_CONTINUOUS_CLOUD",
            "VULNSCAN_CONTINUOUS_K8S",
            "VULNSCAN_CONTINUOUS_IAC",
            "VULNSCAN_CONTINUOUS_CLOUD_ZT",
            "VULNSCAN_CONTINUOUS_AGENT_GAP"
    );

    private final ScheduleService scheduleService;
    private final ContinuousEdrService continuousEdrService;
    private final ContinuousSbomService continuousSbomService;
    private final ContinuousDetectService continuousDetectService;
    private final ContinuousEuComplianceService continuousEuComplianceService;

    public ContinuousCnappService(ScheduleService scheduleService,
                                  ContinuousEdrService continuousEdrService,
                                  ContinuousSbomService continuousSbomService,
                                  ContinuousDetectService continuousDetectService,
                                  ContinuousEuComplianceService continuousEuComplianceService) {
        this.scheduleService = scheduleService;
        this.continuousEdrService = continuousEdrService;
        this.continuousSbomService = continuousSbomService;
        this.continuousDetectService = continuousDetectService;
        this.continuousEuComplianceService = continuousEuComplianceService;
    }

    @PostConstruct
    public void bootstrap() {
        bootstrapFrom(System.getenv());
    }

    /**
     * Package-visible so tests can drive bootstrap with a synthetic env map instead of
     * mutating real process environment variables.
     */
    void bootstrapFrom(Map<String, String> env) {
        Map<String, String> e = env == null ? Map.of() : env;
        String cron = e.getOrDefault("VULNSCAN_CONTINUOUS_CRON", "0 */6 * * *");
        try {
            String target = e.getOrDefault("VULNSCAN_CONTINUOUS_CLOUD", "").trim();
            if (!target.isBlank()) {
                boolean hasInventory = scheduleService.list().stream()
                        .anyMatch(s -> s.getTargetType() == ScanTargetType.CLOUD_INVENTORY
                                && target.equalsIgnoreCase(s.getTarget()));
                if (!hasInventory) {
                    ScheduleEntity s = scheduleService.create(cron, ScanTargetType.CLOUD_INVENTORY, target, Map.of());
                    log.info("Continuous CNAPP inventory schedule created {}", s.getId());
                }
                ensure(cron, ScanTargetType.AGENTLESS, target);
                ensure(cron, ScanTargetType.IMAGE_AGENTLESS, target);
                ensure(cron, ScanTargetType.SNAPSHOT_AGENTLESS, target);
                ensure(cron, ScanTargetType.DSPM, target);
                ensure(cron, ScanTargetType.CIEM, target);
                log.info("Continuous CNAPP cloud pipeline armed for {}", target);
            }

            String k8sTarget = e.getOrDefault("VULNSCAN_CONTINUOUS_K8S",
                    target.isBlank() ? "" : "current").trim();
            if (!target.isBlank() && !"false".equalsIgnoreCase(k8sTarget) && !k8sTarget.isBlank()) {
                ensure(cron, ScanTargetType.KUBERNETES, k8sTarget);
            } else if (target.isBlank() && !k8sTarget.isBlank() && !"false".equalsIgnoreCase(k8sTarget)) {
                ensure(cron, ScanTargetType.KUBERNETES, k8sTarget);
            }

            String iac = e.getOrDefault("VULNSCAN_CONTINUOUS_IAC", "").trim();
            if (!iac.isBlank() && !"false".equalsIgnoreCase(iac)) {
                ensure(cron, ScanTargetType.IAC, iac, Map.of("ownedTarget", "true"));
                log.info("Continuous IAC (Checkov/Trivy) scheduled for {}", iac);
            }

            String cloudZt = e.getOrDefault("VULNSCAN_CONTINUOUS_CLOUD_ZT", "").trim();
            if (!cloudZt.isBlank() && !"false".equalsIgnoreCase(cloudZt)) {
                ensure(cron, ScanTargetType.CLOUD_ZT, cloudZt, Map.of("prowler", "true", "ownedTarget", "true"));
                log.info("Continuous CLOUD_ZT (+ optional Prowler) scheduled for {}", cloudZt);
            }

            String agentGap = e.getOrDefault("VULNSCAN_CONTINUOUS_AGENT_GAP", "").trim();
            if (!agentGap.isBlank() && !"false".equalsIgnoreCase(agentGap)) {
                ensure(cron, ScanTargetType.AGENT_GAP, agentGap, Map.of("ownedTarget", "true"));
                log.info("Continuous AGENT_GAP (live kubectl/Falco baseline) scheduled for {}", agentGap);
            }
        } catch (Exception ex) {
            log.warn("Continuous CNAPP bootstrap skipped: {}", ex.getMessage());
        }
    }

    /**
     * UI-facing summary of which continuous-scan env vars are armed and what they target,
     * without re-running the schedule bootstrap logic. Also reports EDR/SBOM continuous-sync
     * arming (separate services, gated by their own env/property) and a list of the DB
     * schedules that this continuous pipeline (or a matching hand-created one) owns.
     */
    public Map<String, Object> status() {
        Map<String, String> env = System.getenv();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cron", env.getOrDefault("VULNSCAN_CONTINUOUS_CRON", "0 */6 * * *"));
        Map<String, Object> armed = new LinkedHashMap<>();
        for (String key : ENV_VARS) {
            String value = env.get(key);
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("armed", isArmed(value));
            entry.put("value", value == null ? "" : value);
            armed.put(key, entry);
        }
        armed.put("VULNSCAN_CONTINUOUS_EDR", edrOrSbomEntry(
                env.get("VULNSCAN_CONTINUOUS_EDR"), continuousEdrService != null && continuousEdrService.isArmed()));
        armed.put("VULNSCAN_CONTINUOUS_SBOM", edrOrSbomEntry(
                env.get("VULNSCAN_CONTINUOUS_SBOM"), continuousSbomService != null && continuousSbomService.isArmed()));
        armed.put("VULNSCAN_CONTINUOUS_DETECT", edrOrSbomEntry(
                env.get("VULNSCAN_CONTINUOUS_DETECT"),
                continuousDetectService != null && continuousDetectService.isArmed()));
        armed.put("VULNSCAN_CONTINUOUS_EU", edrOrSbomEntry(
                env.get("VULNSCAN_CONTINUOUS_EU"),
                continuousEuComplianceService != null && continuousEuComplianceService.isArmed()));
        out.put("envVars", armed);
        out.put("euArmed", continuousEuComplianceService != null && continuousEuComplianceService.isArmed());
        if (continuousDetectService != null) {
            out.put("detect", continuousDetectService.status());
        }
        if (continuousEuComplianceService != null) {
            out.put("eu", continuousEuComplianceService.status());
        }
        List<ScheduleEntity> schedules = scheduleService.list();
        out.put("scheduleCount", schedules.size());
        out.put("schedules", continuousScheduleSummaries(schedules, env));
        return out;
    }

    private static Map<String, Object> edrOrSbomEntry(String value, boolean armed) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("armed", armed);
        entry.put("value", value == null ? "" : value);
        return entry;
    }

    /**
     * Schedules that look continuous-owned: either explicitly tagged {@code ownedTarget=true}
     * (as {@link #ensure} stamps on everything it creates except the initial cloud-inventory
     * schedule) or a {@code CLOUD_INVENTORY} schedule whose target matches the currently
     * configured {@code VULNSCAN_CONTINUOUS_CLOUD} value.
     */
    private static List<Map<String, Object>> continuousScheduleSummaries(List<ScheduleEntity> schedules,
                                                                          Map<String, String> env) {
        String cloudTarget = env.getOrDefault("VULNSCAN_CONTINUOUS_CLOUD", "").trim();
        List<Map<String, Object>> out = new ArrayList<>();
        for (ScheduleEntity s : schedules) {
            if (!looksContinuous(s, cloudTarget)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", s.getId() == null ? null : s.getId().toString());
            m.put("cron", s.getCron());
            m.put("targetType", s.getTargetType() == null ? null : s.getTargetType().name());
            m.put("target", s.getTarget());
            out.add(m);
        }
        return out;
    }

    private static boolean looksContinuous(ScheduleEntity s, String cloudTarget) {
        String opts = s.getOptionsJson() == null ? "" : s.getOptionsJson().toLowerCase(Locale.ROOT);
        if (opts.contains("\"ownedtarget\":\"true\"") || opts.contains("\"ownedtarget\": \"true\"")) {
            return true;
        }
        return s.getTargetType() == ScanTargetType.CLOUD_INVENTORY
                && !cloudTarget.isBlank() && cloudTarget.equalsIgnoreCase(s.getTarget());
    }

    private static boolean isArmed(String value) {
        return value != null && !value.isBlank() && !"false".equalsIgnoreCase(value.trim());
    }

    private void ensure(String cron, ScanTargetType type, String target) {
        ensure(cron, type, target, Map.of("ownedTarget", "true"));
    }

    private void ensure(String cron, ScanTargetType type, String target, Map<String, String> options) {
        List<ScheduleEntity> all = scheduleService.list();
        boolean exists = all.stream().anyMatch(s -> s.getTargetType() == type
                && target.equalsIgnoreCase(s.getTarget()));
        if (!exists) {
            scheduleService.create(cron, type, target, options);
        }
    }
}
