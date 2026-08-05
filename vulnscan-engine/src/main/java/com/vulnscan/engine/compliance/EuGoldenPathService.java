package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuEvaluatorShareRunEntity;
import com.vulnscan.core.entity.EuGoldenPathRunEntity;
import com.vulnscan.core.entity.EuGoldenPathStepResultEntity;
import com.vulnscan.core.entity.EuReferenceAcceptanceRunEntity;
import com.vulnscan.core.repository.EuEvaluatorShareRunRepository;
import com.vulnscan.core.repository.EuGoldenPathRunRepository;
import com.vulnscan.core.repository.EuGoldenPathStepResultRepository;
import com.vulnscan.core.repository.EuReferenceAcceptanceRunRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.ci.SarifMergeBoardService;
import com.vulnscan.engine.cnapp.LeadershipScorecardService;
import com.vulnscan.engine.external.AirGapCatalogApplianceService;
import com.vulnscan.engine.mssp.MsspPortalService;
import com.vulnscan.engine.notify.NotificationChannelService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 191/193/194/211 — EU golden path orchestrator lite.
 * Sequences EU services into one fixed eight-step operator path (adds ARTICLE_BIND + AIRGAP_FRESH),
 * persists each step result and derives the single concrete next action a leadership user should click.
 * Not a GRC workflow engine / not a notified-body certification product / not an ENISA filing SaaS.
 */
@Service
public class EuGoldenPathService {

    public static final String CUE =
            "EU golden path orchestrator lite — sequences existing EU services; "
                    + "not a GRC workflow engine / not a notified-body certification product / not an ENISA filing SaaS";
    public static final int WAVE = 211;

    public static final String STEP_ONBOARD_PRODUCT = "ONBOARD_PRODUCT";
    public static final String STEP_READINESS_GRADE = "READINESS_GRADE";
    public static final String STEP_ARTICLE_BIND = "ARTICLE_BIND";
    public static final String STEP_CLOSE_SLA_CVD = "CLOSE_SLA_CVD";
    public static final String STEP_AUTHORITY_PACK = "AUTHORITY_PACK";
    public static final String STEP_SEAL_CAPSULE = "SEAL_CAPSULE";
    public static final String STEP_AIRGAP_FRESH = "AIRGAP_FRESH";
    public static final String STEP_PUBLIC_TRANSPARENCY = "PUBLIC_TRANSPARENCY";

    /** Fixed order — the path never reorders, it only advances. */
    public static final List<String> STEPS = List.of(
            STEP_ONBOARD_PRODUCT,
            STEP_READINESS_GRADE,
            STEP_ARTICLE_BIND,
            STEP_CLOSE_SLA_CVD,
            STEP_AUTHORITY_PACK,
            STEP_SEAL_CAPSULE,
            STEP_AIRGAP_FRESH,
            STEP_PUBLIC_TRANSPARENCY);

    private static final Map<String, String> STEP_TITLES = Map.ofEntries(
            Map.entry(STEP_ONBOARD_PRODUCT, "Onboard a CRA/NIS2 product"),
            Map.entry(STEP_READINESS_GRADE, "Grade EU readiness and snapshot it"),
            Map.entry(STEP_ARTICLE_BIND, "Bind article evidence with content hashes"),
            Map.entry(STEP_CLOSE_SLA_CVD, "Close the SLA / CVD open counts"),
            Map.entry(STEP_AUTHORITY_PACK, "Generate the authority notification pack"),
            Map.entry(STEP_SEAL_CAPSULE, "Seal the signed evidence capsule"),
            Map.entry(STEP_AIRGAP_FRESH, "Refresh air-gap catalogs to green freshness"),
            Map.entry(STEP_PUBLIC_TRANSPARENCY, "Publish the public transparency surface"));

    private static final String STATUS_OK = "OK";
    private static final String STATUS_PARTIAL = "PARTIAL";
    private static final String STATUS_SKIPPED = "SKIPPED";
    private static final String STATUS_FAILED = "FAILED";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final EuGoldenPathRunRepository runRepository;
    private final EuGoldenPathStepResultRepository stepResultRepository;
    private final AuditService auditService;

    private final ObjectProvider<CraNis2EvidenceService> craEvidenceProvider;
    private final ObjectProvider<CraPublicPortalMetaService> portalMetaProvider;
    private final ObjectProvider<CraPublicTransparencyIndexService> transparencyIndexProvider;
    private final ObjectProvider<EuComplianceReadinessService> readinessProvider;
    private final ObjectProvider<EuSlaBoardAlertService> slaAlertProvider;
    private final ObjectProvider<CvdDisclosureService> cvdProvider;
    private final ObjectProvider<Nis2IncidentNotificationService> nis2IncidentProvider;
    private final ObjectProvider<Nis2AuthorityNotificationPackService> authorityPackProvider;
    private final ObjectProvider<DoraSupervisoryExportService> doraExportProvider;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleProvider;
    private final ObjectProvider<EuTrendAlertService> trendAlertProvider;
    private final ObjectProvider<EuArticleTraceabilityService> articleTraceProvider;
    private final ObjectProvider<AirGapCatalogApplianceService> airGapProvider;
    private final ObjectProvider<LeadershipScorecardService> leadershipProvider;
    private final ObjectProvider<NotificationChannelService> notificationProvider;
    private final ObjectProvider<MsspPortalService> msspPortalProvider;
    private final ObjectProvider<EuQesHandoffService> qesHandoffProvider;
    private final ObjectProvider<EuLeadershipProofService> proofProvider;
    private final ObjectProvider<SarifMergeBoardService> sarifMergeProvider;
    private final ObjectProvider<EuEvidenceGapGateService> evidenceGateProvider;
    private final EuReferenceAcceptanceRunRepository acceptanceRunRepository;
    private final EuEvaluatorShareRunRepository evaluatorShareRunRepository;

    public EuGoldenPathService(EuGoldenPathRunRepository runRepository,
                               EuGoldenPathStepResultRepository stepResultRepository,
                               AuditService auditService,
                               ObjectProvider<CraNis2EvidenceService> craEvidenceProvider,
                               ObjectProvider<CraPublicPortalMetaService> portalMetaProvider,
                               ObjectProvider<CraPublicTransparencyIndexService> transparencyIndexProvider,
                               ObjectProvider<EuComplianceReadinessService> readinessProvider,
                               ObjectProvider<EuSlaBoardAlertService> slaAlertProvider,
                               ObjectProvider<CvdDisclosureService> cvdProvider,
                               ObjectProvider<Nis2IncidentNotificationService> nis2IncidentProvider,
                               ObjectProvider<Nis2AuthorityNotificationPackService> authorityPackProvider,
                               ObjectProvider<DoraSupervisoryExportService> doraExportProvider,
                               ObjectProvider<SignedEvidenceCapsuleService> capsuleProvider,
                               ObjectProvider<EuTrendAlertService> trendAlertProvider,
                               ObjectProvider<EuArticleTraceabilityService> articleTraceProvider,
                               ObjectProvider<AirGapCatalogApplianceService> airGapProvider,
                               ObjectProvider<LeadershipScorecardService> leadershipProvider,
                               ObjectProvider<NotificationChannelService> notificationProvider,
                               ObjectProvider<MsspPortalService> msspPortalProvider,
                               ObjectProvider<EuQesHandoffService> qesHandoffProvider,
                               ObjectProvider<EuLeadershipProofService> proofProvider,
                               ObjectProvider<SarifMergeBoardService> sarifMergeProvider,
                               ObjectProvider<EuEvidenceGapGateService> evidenceGateProvider,
                               EuReferenceAcceptanceRunRepository acceptanceRunRepository,
                               EuEvaluatorShareRunRepository evaluatorShareRunRepository) {
        this.runRepository = runRepository;
        this.stepResultRepository = stepResultRepository;
        this.auditService = auditService;
        this.craEvidenceProvider = craEvidenceProvider;
        this.portalMetaProvider = portalMetaProvider;
        this.transparencyIndexProvider = transparencyIndexProvider;
        this.readinessProvider = readinessProvider;
        this.slaAlertProvider = slaAlertProvider;
        this.cvdProvider = cvdProvider;
        this.nis2IncidentProvider = nis2IncidentProvider;
        this.authorityPackProvider = authorityPackProvider;
        this.doraExportProvider = doraExportProvider;
        this.capsuleProvider = capsuleProvider;
        this.trendAlertProvider = trendAlertProvider;
        this.articleTraceProvider = articleTraceProvider;
        this.airGapProvider = airGapProvider;
        this.leadershipProvider = leadershipProvider;
        this.notificationProvider = notificationProvider;
        this.msspPortalProvider = msspPortalProvider;
        this.qesHandoffProvider = qesHandoffProvider;
        this.proofProvider = proofProvider;
        this.sarifMergeProvider = sarifMergeProvider;
        this.evidenceGateProvider = evidenceGateProvider;
        this.acceptanceRunRepository = acceptanceRunRepository;
        this.evaluatorShareRunRepository = evaluatorShareRunRepository;
    }

    // --- status / summary / readiness ---

    @Transactional(readOnly = true)
    public Map<String, Object> status(UUID tenantId) {
        return status(tenantId, "manufacturer");
    }

    /** Wave 228 — role-flavored next-action cues (same 8 steps; cues only). */
    @Transactional(readOnly = true)
    public Map<String, Object> status(UUID tenantId, String role) {
        EuGoldenPathRunEntity run = latestRun(tenantId);
        if (run == null) {
            return synthesizedStatus(tenantId, role);
        }
        List<EuGoldenPathStepResultEntity> results = stepResultRepository
                .findByRunIdOrderByCreatedAtAsc(run.getId());
        return statusView(run, results, tenantId, role);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuGoldenPathRunEntity> runs = runsFor(tenantId);
        Map<String, Object> status = status(tenantId);

        int complete = 0, inProgress = 0;
        for (EuGoldenPathRunEntity r : runs) {
            if ("COMPLETE".equals(r.getStatus())) complete++;
            else inProgress++;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runs", runs.size());
        out.put("runsComplete", complete);
        out.put("runsInProgress", inProgress);
        out.put("completedSteps", status.get("completedSteps"));
        out.put("totalSteps", STEPS.size());
        out.put("currentStep", status.get("currentStep"));
        out.put("nextAction", status.get("nextAction"));
        out.put("scorePercent", status.get("scorePercent"));
        out.put("grade", status.get("grade"));
        out.put("recentRuns", runs.stream().limit(5).map(EuGoldenPathService::runView).toList());
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    /** Live EU readiness behind the path hero — the grade the operator is trying to move. */
    @Transactional
    public Map<String, Object> readiness(UUID tenantId) {
        EuComplianceReadinessService svc = readinessProvider.getIfAvailable();
        Map<String, Object> out = new LinkedHashMap<>();
        if (svc == null) {
            out.put("available", false);
            out.put("scorePercent", null);
            out.put("grade", null);
            out.put("gaps", List.of());
            out.put("gapCount", 0);
        } else {
            Map<String, Object> readiness = svc.readiness(tenantId);
            out.put("available", true);
            out.put("scorePercent", readiness.get("scorePercent"));
            out.put("grade", readiness.get("grade"));
            out.put("gapCount", readiness.get("gapCount"));
            out.put("gaps", readiness.get("gaps"));
            out.put("moduleScores", readiness.get("moduleScores"));
        }
        Map<String, Object> status = status(tenantId);
        out.put("completedSteps", status.get("completedSteps"));
        out.put("totalSteps", STEPS.size());
        out.put("nextAction", status.get("nextAction"));
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    // --- advance ---

    @Transactional
    public Map<String, Object> advance(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", true);
        String requested = str(body, "step");

        EuGoldenPathRunEntity run = activeRun(tenantId);
        Set<String> completed = completedStepCodes(run);

        String step = requested != null ? normalizeStep(requested) : nextIncompleteStep(completed);
        if (step == null) {
            Map<String, Object> out = status(tenantId);
            out.put("dryRun", dryRun);
            out.put("executed", false);
            out.put("step", null);
            out.put("reason", "All " + STEPS.size() + " golden path steps already complete");
            return out;
        }

        if (dryRun) {
            Map<String, Object> plan = planStep(step, tenantId);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("executed", false);
            out.put("wouldPersist", true);
            out.put("step", step);
            out.put("stepTitle", STEP_TITLES.get(step));
            out.put("plan", plan);
            out.put("completedSteps", completed.size());
            out.put("totalSteps", STEPS.size());
            out.put("runId", run == null ? null : run.getId().toString());
            out.put("nextAction", nextActionFor(completed, "manufacturer"));
            out.put("steps", stepRows(run, completed));
            out.put("wave", WAVE);
            out.put("cue", "Advance dry-run (default) — set dryRun:false to execute " + step + " and persist");
            return out;
        }

        Map<String, Object> result;
        String stepStatus;
        try {
            result = executeStep(step, tenantId, actor);
            stepStatus = String.valueOf(result.getOrDefault("stepStatus", STATUS_OK));
            result.remove("stepStatus");
        } catch (RuntimeException ex) {
            result = new LinkedHashMap<>();
            result.put("error", ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage());
            stepStatus = STATUS_FAILED;
        }

        if (run == null) {
            run = newRun(tenantId, actor);
        }

        EuGoldenPathStepResultEntity row = new EuGoldenPathStepResultEntity();
        row.setId(UUID.randomUUID());
        row.setRunId(run.getId());
        row.setTenantId(tenantId);
        row.setStepCode(step);
        row.setStatus(stepStatus);
        row.setResultJson(truncate(toJson(result), 8000));
        row.setCreatedAt(Instant.now());
        stepResultRepository.save(row);

        List<EuGoldenPathStepResultEntity> results = stepResultRepository
                .findByRunIdOrderByCreatedAtAsc(run.getId());
        Set<String> nowComplete = completedFrom(results);

        run.setCurrentStep(step);
        run.setStatus(nowComplete.size() >= STEPS.size() ? "COMPLETE" : "IN_PROGRESS");
        run.setNextAction(nextActionFor(nowComplete, "manufacturer"));
        run.setActor(actor);
        run.setDetailJson(truncate(toJson(Map.of(
                "completedSteps", nowComplete.size(),
                "totalSteps", STEPS.size(),
                "lastStep", step,
                "lastStepStatus", stepStatus)), 8000));
        run.setUpdatedAt(Instant.now());
        runRepository.save(run);

        auditService.record("EU_GOLDEN_PATH_ADVANCE", actor, "EuGoldenPathRun", run.getId().toString(),
                "step=" + step + " status=" + stepStatus + " completed=" + nowComplete.size(), tenantId);

        Map<String, Object> out = statusView(run, results, tenantId, "manufacturer");
        out.put("dryRun", false);
        out.put("executed", true);
        out.put("step", step);
        out.put("stepTitle", STEP_TITLES.get(step));
        out.put("stepStatus", stepStatus);
        out.put("result", result);
        return out;
    }

    // --- Wave 193: week-ops digest ---

    @Transactional
    public Map<String, Object> weeklyDigest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", true);

        Map<String, Object> openCounts = new LinkedHashMap<>();
        Map<String, Object> sources = new LinkedHashMap<>();

        EuSlaBoardAlertService sla = slaAlertProvider.getIfAvailable();
        if (sla == null) {
            openCounts.put("slaAlertsOpen", 0);
            sources.put("slaAlertsOpen", "unavailable");
        } else {
            Map<String, Object> s = sla.summary(tenantId);
            openCounts.put("slaAlertsOpen", intVal(s.get("open")));
            openCounts.put("slaAlertsTotal", intVal(s.get("total")));
            sources.put("slaAlertsOpen", "EuSlaBoardAlertService.summary");
        }

        EuTrendAlertService trends = trendAlertProvider.getIfAvailable();
        if (trends == null) {
            openCounts.put("trendAlertsOpen", 0);
            sources.put("trendAlertsOpen", "unavailable");
        } else {
            Map<String, Object> s = trends.summary(tenantId);
            openCounts.put("trendAlertsOpen", intVal(s.get("open")));
            openCounts.put("trendAlertsTotal", intVal(s.get("total")));
            sources.put("trendAlertsOpen", "EuTrendAlertService.summary");
        }

        EuArticleTraceabilityService articles = articleTraceProvider.getIfAvailable();
        if (articles == null) {
            openCounts.put("articleGapCount", 0);
            sources.put("articleGapCount", "unavailable");
        } else {
            Map<String, Object> r = articles.readiness(tenantId);
            openCounts.put("articleGapCount", intVal(r.get("gapCount")));
            openCounts.put("articlesTotal", intVal(r.get("articlesTotal")));
            sources.put("articleGapCount", "EuArticleTraceabilityService.readiness");
        }

        AirGapCatalogApplianceService airGap = airGapProvider.getIfAvailable();
        if (airGap == null) {
            openCounts.put("airGapStaleCount", 0);
            sources.put("airGapStaleCount", "unavailable");
        } else {
            Map<String, Object> f = airGap.freshness(tenantId);
            openCounts.put("airGapStaleCount", intVal(f.get("openStaleCount")));
            openCounts.put("airGapMissingCount", intVal(f.get("missingCount")));
            sources.put("airGapStaleCount", "AirGapCatalogApplianceService.freshness");
        }

        // Wave 217 — isolation drill cue (read-only; does not run the drill inside this TX)
        MsspPortalService portal = msspPortalProvider.getIfAvailable();
        if (portal == null) {
            openCounts.put("isolationDrillOpen", 1);
            openCounts.put("isolationDrillAgeHours", -1);
            openCounts.put("isolationDrillPass", false);
            sources.put("isolationDrillOpen", "unavailable");
        } else {
            try {
                Map<String, Object> latest = portal.latestIsolationDrill(tenantId);
                boolean available = Boolean.TRUE.equals(latest.get("available"));
                boolean pass = Boolean.TRUE.equals(latest.get("pass"));
                long ageHours = -1;
                if (available && latest.get("createdAt") != null) {
                    try {
                        Instant created = Instant.parse(String.valueOf(latest.get("createdAt")));
                        ageHours = Math.max(0, Duration.between(created, Instant.now()).toHours());
                    } catch (Exception ignored) { }
                }
                boolean stale = !available || !pass || ageHours < 0 || ageHours > 168;
                openCounts.put("isolationDrillOpen", stale ? 1 : 0);
                openCounts.put("isolationDrillAgeHours", ageHours);
                openCounts.put("isolationDrillPass", pass);
                openCounts.put("isolationDrillAvailable", available);
                sources.put("isolationDrillOpen", "MsspPortalService.latestIsolationDrill");
            } catch (Exception e) {
                openCounts.put("isolationDrillOpen", 1);
                openCounts.put("isolationDrillAgeHours", -1);
                openCounts.put("isolationDrillPass", false);
                sources.put("isolationDrillOpen", "error");
            }
        }

        // Wave 229 — reference acceptance freshness cue
        List<EuReferenceAcceptanceRunEntity> accepts = tenantId == null
                ? acceptanceRunRepository.findAllByOrderByCreatedAtDesc()
                : acceptanceRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (accepts.isEmpty()) {
            openCounts.put("acceptanceOpen", 1);
            openCounts.put("acceptanceAgeHours", -1);
            openCounts.put("acceptancePass", false);
            sources.put("acceptanceOpen", "none");
        } else {
            EuReferenceAcceptanceRunEntity latest = accepts.get(0);
            long ageHours = -1;
            if (latest.getCreatedAt() != null) {
                ageHours = Math.max(0, Duration.between(latest.getCreatedAt(), Instant.now()).toHours());
            }
            boolean stale = !latest.isPass() || ageHours < 0 || ageHours > 168;
            openCounts.put("acceptanceOpen", stale ? 1 : 0);
            openCounts.put("acceptanceAgeHours", ageHours);
            openCounts.put("acceptancePass", latest.isPass());
            sources.put("acceptanceOpen", "EuReferenceAcceptanceRunRepository");
        }

        // Wave 240 — QES SENT-without-RETURNED cue (optional surface; no packs = closed)
        EuQesHandoffService qes = qesHandoffProvider.getIfAvailable();
        if (qes == null) {
            openCounts.put("qesReturnOpen", 0);
            sources.put("qesReturnOpen", "unavailable");
        } else {
            try {
                Map<String, Object> qs = qes.summary(tenantId);
                int sent = intVal(qs.get("sent"));
                int returned = intVal(qs.get("returned"));
                int pending = Math.max(0, sent - returned);
                openCounts.put("qesReturnOpen", pending);
                openCounts.put("qesSent", sent);
                openCounts.put("qesReturned", returned);
                sources.put("qesReturnOpen", "EuQesHandoffService.summary");
            } catch (Exception e) {
                openCounts.put("qesReturnOpen", 0);
                sources.put("qesReturnOpen", "error");
            }
        }

        // Wave 240 — evaluator share freshness (7-day; missing share = open cue)
        List<EuEvaluatorShareRunEntity> shares = tenantId == null
                ? evaluatorShareRunRepository.findAllByOrderByCreatedAtDesc()
                : evaluatorShareRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (shares.isEmpty()) {
            openCounts.put("evaluatorShareOpen", 1);
            openCounts.put("evaluatorShareAgeHours", -1);
            openCounts.put("evaluatorSharePass", false);
            sources.put("evaluatorShareOpen", "none");
        } else {
            EuEvaluatorShareRunEntity latestShare = shares.get(0);
            long shareAge = -1;
            if (latestShare.getCreatedAt() != null) {
                shareAge = Math.max(0, Duration.between(latestShare.getCreatedAt(), Instant.now()).toHours());
            }
            boolean shareStale = !latestShare.isPass() || shareAge < 0 || shareAge > 168;
            openCounts.put("evaluatorShareOpen", shareStale ? 1 : 0);
            openCounts.put("evaluatorShareAgeHours", shareAge);
            openCounts.put("evaluatorSharePass", latestShare.isPass());
            sources.put("evaluatorShareOpen", "EuEvaluatorShareRunRepository");
        }

        Map<String, Object> pathStatus = status(tenantId);
        int completedSteps = intVal(pathStatus.get("completedSteps"));
        int openSteps = STEPS.size() - completedSteps;
        openCounts.put("pathStepsOpen", openSteps);

        int totalOpen = intVal(openCounts.get("slaAlertsOpen"))
                + intVal(openCounts.get("trendAlertsOpen"))
                + intVal(openCounts.get("articleGapCount"))
                + intVal(openCounts.get("airGapStaleCount"))
                + intVal(openCounts.get("isolationDrillOpen"))
                + intVal(openCounts.get("acceptanceOpen"))
                + intVal(openCounts.get("qesReturnOpen"))
                + intVal(openCounts.get("evaluatorShareOpen"));
        openCounts.put("totalOpen", totalOpen);

        String narrative = buildNarrative(openCounts, pathStatus, totalOpen, openSteps);
        String weekOpsCloseHint = "POST /api/v1/compliance/eu/path/week-ops-close";

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("kind", "eu-golden-path-weekly");
        payload.put("wave", 274);
        payload.put("subject", "EU week-ops digest — " + totalOpen + " open item(s), "
                + completedSteps + "/" + STEPS.size() + " path steps done");
        payload.put("narrative", narrative);
        payload.put("openCounts", openCounts);
        payload.put("sources", sources);
        payload.put("nextAction", pathStatus.get("nextAction"));
        payload.put("weekOpsCloseHint", weekOpsCloseHint);
        payload.put("scorePercent", pathStatus.get("scorePercent"));
        payload.put("grade", pathStatus.get("grade"));
        payload.put("generatedAt", Instant.now().toString());
        payload.put("tenantId", tenantId == null ? null : tenantId.toString());
        payload.put("cue", CUE);

        NotificationChannelService notifier = notificationProvider.getIfAvailable();
        Map<String, Object> notify = new LinkedHashMap<>();
        if (notifier == null) {
            notify.put("available", false);
            notify.put("dryRun", dryRun);
            notify.put("plannedPayload", payload);
            notify.put("cue", "No NotificationChannelService — planned digest payload only");
        } else if (dryRun) {
            notify.put("available", true);
            notify.put("dryRun", true);
            notify.put("wouldFanOut", true);
            notify.put("event", "digest.eu-golden-path");
            notify.put("plannedPayload", payload);
        } else {
            notify.putAll(notifier.fanOut("digest.eu-golden-path", payload));
            notify.put("available", true);
            notify.put("dryRun", false);
            auditService.record("EU_GOLDEN_PATH_WEEKLY_DIGEST", actor, "EuGoldenPathRun", null,
                    "totalOpen=" + totalOpen + " sent=" + notify.getOrDefault("sent", 0), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("openCounts", openCounts);
        out.put("sources", sources);
        out.put("narrative", narrative);
        out.put("digest", payload);
        out.put("notify", notify);
        out.put("completedSteps", completedSteps);
        out.put("totalSteps", STEPS.size());
        out.put("weekOpsCloseHint", weekOpsCloseHint);
        out.put("sarifMergeSummary", sarifMergeSummary(tenantId));
        out.put("euEvidenceGateSummary", evidenceGateSummary(tenantId, actor));
        out.put("wave", 313);
        out.put("cue", dryRun
                ? "Weekly digest dry-run (default) — set dryRun:false to fan-out digest.eu-golden-path"
                : CUE);
        return out;
    }

    /** Wave 313 — SARIF merge rollup for week-ops digest. */
    private Map<String, Object> sarifMergeSummary(UUID tenantId) {
        SarifMergeBoardService sarif = sarifMergeProvider.getIfAvailable();
        Map<String, Object> out = new LinkedHashMap<>();
        if (sarif == null) {
            out.put("available", false);
            out.put("itemCount", 0);
            out.put("taggedCount", 0);
            return out;
        }
        try {
            Map<String, Object> excerpt = sarif.excerpt(tenantId);
            out.put("available", true);
            out.put("itemCount", excerpt.getOrDefault("itemCount", 0));
            out.put("taggedCount", excerpt.getOrDefault("taggedCount", 0));
            out.put("byArticle", excerpt.get("byArticle"));
            out.put("wave", 313);
        } catch (Exception e) {
            out.put("available", false);
            out.put("itemCount", 0);
            out.put("taggedCount", 0);
        }
        return out;
    }

    /** Wave 313 — EU evidence-gate rollup for week-ops digest. */
    private Map<String, Object> evidenceGateSummary(UUID tenantId, String actor) {
        EuEvidenceGapGateService gate = evidenceGateProvider.getIfAvailable();
        Map<String, Object> out = new LinkedHashMap<>();
        if (gate == null) {
            out.put("available", false);
            out.put("passed", false);
            out.put("gapCount", 0);
            return out;
        }
        try {
            Map<String, Object> eval = gate.evaluate(
                    Map.of("failOn", List.of("CRA", "NIS2"), "maxGaps", 0, "dryRun", true),
                    tenantId, actor == null ? "system" : actor);
            out.put("available", true);
            out.put("passed", eval.get("passed"));
            out.put("gapCount", eval.get("gapCount"));
            out.put("wave", 313);
        } catch (Exception e) {
            out.put("available", false);
            out.put("passed", false);
            out.put("gapCount", 0);
        }
        return out;
    }

    /**
     * Wave 256/260/263 — one-click week-ops close: isolation → acceptance (once) → share.
     * Default dryRun:true so operators can preview without persistence.
     */
    public Map<String, Object> weekOpsClose(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", true);
        String role = str(body, "role");
        if (role == null || role.isBlank()) role = "manufacturer";

        Map<String, Object> isolation = new LinkedHashMap<>();
        MsspPortalService portal = msspPortalProvider.getIfAvailable();
        if (portal == null) {
            isolation.put("available", false);
            isolation.put("cue", "MsspPortalService unavailable");
        } else {
            isolation.putAll(portal.isolationDrill(Map.of("dryRun", dryRun), tenantId, actor));
            isolation.put("available", true);
        }

        Map<String, Object> acceptance = new LinkedHashMap<>();
        Map<String, Object> share = new LinkedHashMap<>();
        EuLeadershipProofService proof = proofProvider.getIfAvailable();
        if (proof == null) {
            acceptance.put("available", false);
            share.put("available", false);
        } else {
            acceptance.putAll(proof.referenceAcceptance(
                    Map.of("dryRun", dryRun, "role", role, "runIsolationDrill", false),
                    tenantId, actor));
            acceptance.put("available", true);
            // Wave 260 — skip second acceptance inside evaluatorShare
            Map<String, Object> shareBody = new LinkedHashMap<>();
            shareBody.put("dryRun", dryRun);
            shareBody.put("role", role);
            shareBody.put("runIsolationDrill", false);
            shareBody.put("skipAcceptance", true);
            shareBody.put("acceptance", acceptance);
            share.putAll(proof.evaluatorShare(shareBody, tenantId, actor));
            share.put("available", true);
        }

        boolean pass = Boolean.TRUE.equals(isolation.get("pass"))
                && Boolean.TRUE.equals(acceptance.get("pass"))
                && Boolean.TRUE.equals(share.get("pass"));

        Map<String, Object> pathStatus = status(tenantId, role);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("role", role);
        out.put("pass", pass);
        out.put("isolation", isolation);
        out.put("acceptance", acceptance);
        out.put("share", share);
        out.put("path", pathStatus);
        out.put("wave", 266);
        out.put("shareWave", share.get("wave") != null ? share.get("wave") : EuLeadershipProofService.SHARE_WAVE);
        out.put("skipAcceptance", true);
        out.put("cue", dryRun
                ? "Week-ops close dry-run — set dryRun:false to persist isolation + acceptance + share"
                : "Week-ops close lite — isolation + acceptance (once) + share; not a SOAR playbook");
        if (!dryRun) {
            auditService.record("EU_WEEK_OPS_CLOSE", actor, "EuGoldenPathRun", null,
                    "pass=" + pass + " role=" + role, tenantId);
        }
        return out;
    }

    // --- Wave 194: evaluator brief ---

    @Transactional
    public Map<String, Object> evaluatorBrief(UUID tenantId) {
        Map<String, Object> pathStatus = status(tenantId);

        LeadershipScorecardService leadership = leadershipProvider.getIfAvailable();
        List<?> honestGaps = List.of();
        if (leadership != null) {
            Object gaps = leadership.honestGaps().get("gaps");
            if (gaps instanceof List<?> list) honestGaps = list;
        }

        Map<String, Object> articleScore = new LinkedHashMap<>();
        EuArticleTraceabilityService articles = articleTraceProvider.getIfAvailable();
        if (articles == null) {
            articleScore.put("available", false);
            articleScore.put("scorePercent", null);
            articleScore.put("gapCount", 0);
            articleScore.put("articlesTotal", 0);
        } else {
            Map<String, Object> r = articles.readiness(tenantId);
            articleScore.put("available", true);
            articleScore.put("scorePercent", r.get("scorePercent"));
            articleScore.put("gapCount", intVal(r.get("gapCount")));
            articleScore.put("articlesTotal", intVal(r.get("articlesTotal")));
            articleScore.put("scoringFormula", r.get("scoringFormula"));
        }

        int completedSteps = intVal(pathStatus.get("completedSteps"));
        Object scorePercent = pathStatus.get("scorePercent");
        Object grade = pathStatus.get("grade");

        String narrative = "EU readiness scores " + (scorePercent == null ? "—" : scorePercent + "%")
                + " (grade " + (grade == null ? "—" : grade) + ") with "
                + completedSteps + "/" + STEPS.size() + " golden path steps executed. "
                + "Article traceability scores "
                + (articleScore.get("scorePercent") == null ? "—" : articleScore.get("scorePercent") + "%")
                + " across " + articleScore.get("articlesTotal") + " tracked article(s) with "
                + articleScore.get("gapCount") + " evidence gap(s). "
                + honestGaps.size() + " capability gap(s) are declared up front rather than claimed as shipped. "
                + "Next action: " + pathStatus.get("nextAction");

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("narrative", narrative);
        out.put("scorePercent", scorePercent);
        out.put("grade", grade);
        out.put("completedSteps", completedSteps);
        out.put("totalSteps", STEPS.size());
        out.put("nextAction", pathStatus.get("nextAction"));
        out.put("honestGaps", honestGaps);
        out.put("gaps", honestGaps);
        out.put("honestGapCount", honestGaps.size());
        out.put("articleScore", articleScore);
        out.put("path", pathStatus);
        out.put("steps", pathStatus.get("steps"));
        out.put("disclaimer",
                "Evaluator narrative only — self-reported readiness against a lab dataset. "
                        + "Not an analyst rating, not a Gartner Magic Quadrant placement, not a certification.");
        out.put("wave", 194);
        out.put("cue", CUE);
        return out;
    }

    /**
     * Wave 202 — anonymized evaluator evidence pack.
     * Redacts org/tenant/email/host cues so a prospect can share the same shape as a design partner.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> referenceExport(UUID tenantId) {
        Map<String, Object> brief = evaluatorBrief(tenantId);
        Map<String, Object> path = redactDeep(brief.get("path"));
        Map<String, Object> article = redactDeep(brief.get("articleScore"));
        Map<String, Object> readinessExport = Map.of();
        EuComplianceReadinessService readiness = readinessProvider.getIfAvailable();
        if (readiness != null) {
            try {
                readinessExport = redactDeep(readiness.export(tenantId));
            } catch (Exception ignored) {
                readinessExport = Map.of("available", false);
            }
        }
        Map<String, Object> articleExport = Map.of();
        EuArticleTraceabilityService articles = articleTraceProvider.getIfAvailable();
        if (articles != null) {
            try {
                articleExport = redactDeep(articles.export(tenantId));
            } catch (Exception ignored) {
                articleExport = Map.of("available", false);
            }
        }
        Map<String, Object> bundle = new LinkedHashMap<>();
        bundle.put("format", "EU_REFERENCE_EVALUATOR_BUNDLE");
        bundle.put("wave", 202);
        bundle.put("generatedAt", Instant.now().toString());
        bundle.put("narrative", String.valueOf(brief.get("narrative"))
                .replaceAll("[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", "[redacted-uuid]")
                .replaceAll("[\\w.+-]+@[\\w.-]+", "[redacted-email]"));
        bundle.put("scorePercent", brief.get("scorePercent"));
        bundle.put("grade", brief.get("grade"));
        bundle.put("completedSteps", brief.get("completedSteps"));
        bundle.put("totalSteps", brief.get("totalSteps"));
        bundle.put("honestGapCount", brief.get("honestGapCount"));
        bundle.put("path", path);
        bundle.put("articleScore", article);
        bundle.put("readinessExport", readinessExport);
        bundle.put("articleExport", articleExport);
        bundle.put("disclaimer",
                "Anonymized evaluator pack — redacts org/tenant identifiers. "
                        + "Not a certification / not a Gartner placement / not legal advice.");
        bundle.put("cue", "EU reference export lite — not a case-study CMS / not a marketing site");
        return bundle;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> redactDeep(Object value) {
        if (!(value instanceof Map<?, ?> map)) {
            return value instanceof Map ? (Map<String, Object>) value : new LinkedHashMap<>();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            String k = String.valueOf(e.getKey());
            Object v = e.getValue();
            if (k.toLowerCase(Locale.ROOT).contains("tenant")
                    || k.toLowerCase(Locale.ROOT).contains("org")
                    || k.equalsIgnoreCase("email")
                    || k.equalsIgnoreCase("actor")
                    || k.equalsIgnoreCase("subject")
                    || k.toLowerCase(Locale.ROOT).endsWith("hostname")
                    || k.equalsIgnoreCase("name") && v instanceof String s && s.contains("@")) {
                out.put(k, "[redacted]");
                continue;
            }
            if (v instanceof Map<?, ?> nested) {
                out.put(k, redactDeep(nested));
            } else if (v instanceof List<?> list) {
                List<Object> items = new ArrayList<>();
                for (Object o : list) {
                    items.add(o instanceof Map<?, ?> m2 ? redactDeep(m2) : o);
                }
                out.put(k, items);
            } else if (v instanceof String s
                    && s.matches("(?i).*[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}.*")) {
                out.put(k, s.replaceAll(
                        "(?i)[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
                        "[redacted-uuid]"));
            } else {
                out.put(k, v);
            }
        }
        return out;
    }

    // --- step execution (real service calls) ---

    private Map<String, Object> executeStep(String step, UUID tenantId, String actor) {
        return switch (step) {
            case STEP_ONBOARD_PRODUCT -> onboardProduct(tenantId, actor);
            case STEP_READINESS_GRADE -> readinessGrade(tenantId, actor);
            case STEP_ARTICLE_BIND -> articleBind(tenantId, actor);
            case STEP_CLOSE_SLA_CVD -> closeSlaCvd(tenantId, actor);
            case STEP_AUTHORITY_PACK -> authorityPack(tenantId, actor);
            case STEP_SEAL_CAPSULE -> sealCapsule(tenantId, actor);
            case STEP_AIRGAP_FRESH -> airGapFresh(tenantId, actor);
            case STEP_PUBLIC_TRANSPARENCY -> publicTransparency(tenantId, actor);
            default -> throw new IllegalArgumentException("unknown step " + step);
        };
    }

    /** Wave 211 — sync article traceability and require at least one content-hashed binding. */
    private Map<String, Object> articleBind(UUID tenantId, String actor) {
        Map<String, Object> out = new LinkedHashMap<>();
        EuArticleTraceabilityService articles = articleTraceProvider.getIfAvailable();
        if (articles == null) {
            out.put("service", "none");
            out.put("stepStatus", STATUS_SKIPPED);
            return out;
        }
        Map<String, Object> synced = articles.sync(
                Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        Map<String, Object> readiness = articles.readiness(tenantId);
        Map<String, Object> summary = articles.summary(tenantId);
        int hashed = intVal(summary.get("bindingsHashed"));
        out.put("service", "EuArticleTraceabilityService");
        out.put("articlesSeeded", intVal(synced.get("articlesSeeded")));
        out.put("bindingsEvaluated", intVal(synced.get("bindingsEvaluated")));
        out.put("scorePercent", readiness.get("scorePercent"));
        out.put("gapCount", readiness.get("gapCount"));
        out.put("bindingsHashed", hashed);
        out.put("bindingsPresent", summary.get("bindingsPresent"));
        out.put("stepStatus", hashed > 0 ? STATUS_OK : STATUS_PARTIAL);
        return out;
    }

    /** Wave 211 — sync air-gap catalogs and prefer GREEN freshness. */
    private Map<String, Object> airGapFresh(UUID tenantId, String actor) {
        Map<String, Object> out = new LinkedHashMap<>();
        AirGapCatalogApplianceService airGap = airGapProvider.getIfAvailable();
        if (airGap == null) {
            out.put("service", "none");
            out.put("stepStatus", STATUS_SKIPPED);
            return out;
        }
        Map<String, Object> synced = airGap.syncBundle(
                Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        Map<String, Object> freshness = airGap.freshness(tenantId);
        int fresh = intVal(freshness.get("freshCount"));
        int stale = intVal(freshness.get("openStaleCount"));
        int missing = intVal(freshness.get("missingCount"));
        String status = stale == 0 && missing == 0 ? "GREEN" : fresh == 0 ? "RED" : "AMBER";
        out.put("service", "AirGapCatalogApplianceService");
        out.put("synced", synced.get("synced") != null ? synced.get("synced") : synced.get("domainsSynced"));
        out.put("freshCount", fresh);
        out.put("openStaleCount", stale);
        out.put("missingCount", missing);
        out.put("freshnessStatus", status);
        out.put("stepStatus", "GREEN".equals(status) ? STATUS_OK : STATUS_PARTIAL);
        return out;
    }

    private Map<String, Object> onboardProduct(UUID tenantId, String actor) {
        Map<String, Object> out = new LinkedHashMap<>();
        CraNis2EvidenceService cra = craEvidenceProvider.getIfAvailable();
        if (cra != null) {
            Map<String, Object> synced = cra.syncProducts(
                    Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            Map<String, Object> obligations = cra.syncObligations(
                    Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            // Seeded obligations sit at OPEN until evaluated — a product is not onboarded
            // until its obligations carry a real MET/OVERDUE verdict.
            Map<String, Object> evaluated = cra.evaluateObligations(Map.of(), tenantId, actor);
            Map<String, Object> summary = cra.summary(tenantId);
            Map<String, Object> readiness = cra.readiness(tenantId);

            out.put("service", "CraNis2EvidenceService");
            out.put("products", intVal(summary.get("products")) > 0
                    ? intVal(summary.get("products")) : intVal(synced.get("upserted")));
            out.put("productsUpserted", intVal(synced.get("upserted")));
            out.put("obligationsUpserted", intVal(obligations.get("upserted")));
            out.put("obligationsTotal", intVal(readiness.get("obligationsTotal")));
            out.put("obligationsEvaluated", intVal(evaluated.get("evaluated")));
            out.put("obligationsMet", intVal(evaluated.get("met")));
            out.put("obligationsOverdue", intVal(evaluated.get("overdue")));
            out.put("craScorePercent", readiness.get("scorePercent"));
            out.put("stepStatus", intVal(out.get("products")) > 0 ? STATUS_OK : STATUS_PARTIAL);
            return out;
        }

        CraPublicPortalMetaService portal = portalMetaProvider.getIfAvailable();
        if (portal != null) {
            Map<String, Object> synced = portal.sync(
                    Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            Map<String, Object> counts = asMap(synced.get("counts"));
            out.put("service", "CraPublicPortalMetaService");
            out.put("products", intVal(counts.get("products")));
            out.put("stepStatus", intVal(counts.get("products")) > 0 ? STATUS_OK : STATUS_PARTIAL);
            return out;
        }

        out.put("service", "none");
        out.put("products", 0);
        out.put("stepStatus", STATUS_SKIPPED);
        return out;
    }

    private Map<String, Object> readinessGrade(UUID tenantId, String actor) {
        Map<String, Object> out = new LinkedHashMap<>();
        EuComplianceReadinessService svc = readinessProvider.getIfAvailable();
        if (svc == null) {
            out.put("service", "none");
            out.put("stepStatus", STATUS_SKIPPED);
            return out;
        }

        Map<String, Object> synced = svc.sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        Map<String, Object> snapshot = svc.snapshot(Map.of("dryRun", false), tenantId, actor);
        Map<String, Object> readiness = svc.readiness(tenantId);

        out.put("service", "EuComplianceReadinessService");
        out.put("modulesSynced", intVal(synced.get("modulesSynced")));
        out.put("scorePercent", readiness.get("scorePercent"));
        out.put("grade", readiness.get("grade"));
        out.put("gapCount", intVal(readiness.get("gapCount")));
        out.put("modulesCounted", intVal(readiness.get("modulesCounted")));
        out.put("snapshotId", snapshot.get("id"));
        out.put("snapshotGrade", snapshot.get("grade"));
        // The path refuses to call this step done without a real composite score behind it.
        out.put("stepStatus", readiness.get("scorePercent") == null ? STATUS_FAILED : STATUS_OK);
        return out;
    }

    private Map<String, Object> closeSlaCvd(UUID tenantId, String actor) {
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Object> openCounts = new LinkedHashMap<>();
        boolean any = false;

        EuSlaBoardAlertService sla = slaAlertProvider.getIfAvailable();
        if (sla != null) {
            any = true;
            Map<String, Object> evaluated = sla.evaluate(
                    Map.of("dryRun", false, "forceSeed", true), tenantId, actor);
            Map<String, Object> summary = sla.summary(tenantId);
            out.put("slaService", "EuSlaBoardAlertService");
            out.put("slaAlertsCreated", intVal(evaluated.get("alertsCreated")));
            openCounts.put("slaAlertsOpen", intVal(summary.get("open")));
            openCounts.put("slaAlertsTotal", intVal(summary.get("total")));
        }

        CvdDisclosureService cvd = cvdProvider.getIfAvailable();
        if (cvd != null) {
            any = true;
            cvd.syncCases(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            Map<String, Object> summary = cvd.summary(tenantId);
            Map<String, Object> readiness = cvd.readiness(tenantId);
            out.put("cvdService", "CvdDisclosureService");
            out.put("cvdScorePercent", readiness.get("scorePercent"));
            openCounts.put("cvdOpenCases", intVal(summary.get("open")));
            openCounts.put("cvdOverdueTriage", intVal(summary.get("overdueTriage")));
            openCounts.put("cvdOverdueFix", intVal(summary.get("overdueFix")));
        }

        int totalOpen = 0;
        for (Object v : openCounts.values()) totalOpen += intVal(v);
        openCounts.put("totalOpen", totalOpen);

        out.put("openCounts", openCounts);
        out.put("stepStatus", any ? STATUS_OK : STATUS_SKIPPED);
        return out;
    }

    private Map<String, Object> authorityPack(UUID tenantId, String actor) {
        Map<String, Object> out = new LinkedHashMap<>();

        Nis2AuthorityNotificationPackService packs = authorityPackProvider.getIfAvailable();
        if (packs != null) {
            // generatePack needs live incidents — seed them through the owning service first.
            Nis2IncidentNotificationService incidents = nis2IncidentProvider.getIfAvailable();
            if (incidents != null) {
                incidents.syncIncidents(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            }
            try {
                Map<String, Object> generated = packs.generatePack(
                        Map.of("packType", "FULL", "dryRun", false), tenantId, actor);
                Map<String, Object> summary = packs.summary(tenantId);
                out.put("service", "Nis2AuthorityNotificationPackService");
                out.put("packType", generated.get("packType"));
                out.put("packsGenerated", intVal(generated.get("generated")));
                out.put("packsTotal", intVal(summary.get("packs")));
                out.put("packsReady", intVal(summary.get("ready")));
                out.put("incidents", intVal(summary.get("incidents")));
                out.put("stepStatus", intVal(generated.get("generated")) > 0 ? STATUS_OK : STATUS_PARTIAL);
                return out;
            } catch (RuntimeException ex) {
                out.put("authorityPackError", ex.getMessage());
            }
        }

        DoraSupervisoryExportService dora = doraExportProvider.getIfAvailable();
        if (dora != null) {
            dora.syncPacks(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            Map<String, Object> generated = dora.generatePack(
                    Map.of("packType", "FULL", "dryRun", false), tenantId, actor);
            Map<String, Object> summary = dora.summary(tenantId);
            out.put("service", "DoraSupervisoryExportService");
            out.put("packsGenerated", intVal(generated.get("generated")));
            out.put("packsTotal", intVal(summary.get("packs")));
            out.put("packsReady", intVal(summary.get("ready")));
            out.put("stepStatus", intVal(summary.get("packs")) > 0 ? STATUS_OK : STATUS_PARTIAL);
            return out;
        }

        out.put("service", "none");
        out.put("packsGenerated", 0);
        out.put("stepStatus", STATUS_SKIPPED);
        return out;
    }

    private Map<String, Object> sealCapsule(UUID tenantId, String actor) {
        Map<String, Object> out = new LinkedHashMap<>();
        SignedEvidenceCapsuleService caps = capsuleProvider.getIfAvailable();
        if (caps == null) {
            out.put("service", "none");
            out.put("sealed", false);
            out.put("stepStatus", STATUS_SKIPPED);
            return out;
        }

        Map<String, Object> key = caps.ensureKey(tenantId, actor);
        Map<String, Object> sealed = caps.seal(
                Map.of("capsuleType", "EU_READINESS", "dryRun", false), tenantId, actor);
        Map<String, Object> summary = caps.summary(tenantId);

        out.put("service", "SignedEvidenceCapsuleService");
        out.put("sealed", Boolean.TRUE.equals(sealed.get("sealed")) || sealed.get("payloadHash") != null);
        out.put("capsuleId", sealed.get("id"));
        out.put("capsuleType", sealed.get("capsuleType"));
        out.put("payloadHash", sealed.get("payloadHash"));
        out.put("signatureAlg", sealed.get("signatureAlg"));
        out.put("publicKeyId", key.get("keyId"));
        out.put("capsulesSealed", intVal(summary.get("sealed")));
        out.put("stepStatus", Boolean.TRUE.equals(out.get("sealed")) ? STATUS_OK : STATUS_PARTIAL);
        return out;
    }

    private Map<String, Object> publicTransparency(UUID tenantId, String actor) {
        Map<String, Object> out = new LinkedHashMap<>();
        boolean any = false;

        CraPublicPortalMetaService portal = portalMetaProvider.getIfAvailable();
        if (portal != null) {
            any = true;
            Map<String, Object> synced = portal.sync(
                    Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            Map<String, Object> counts = asMap(synced.get("counts"));
            out.put("portalService", "CraPublicPortalMetaService");
            out.put("portalProducts", intVal(counts.get("products")));
            out.put("portalAdvisories", intVal(counts.get("advisories")));
        }

        CraPublicTransparencyIndexService index = transparencyIndexProvider.getIfAvailable();
        if (index != null) {
            any = true;
            Map<String, Object> synced = index.sync(
                    Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            Map<String, Object> readiness = index.readiness(tenantId);
            out.put("indexService", "CraPublicTransparencyIndexService");
            out.put("indexed", intVal(synced.get("indexed")));
            out.put("transparencyScorePercent", readiness.get("scorePercent"));
            out.put("activeProducts", intVal(readiness.get("activeProducts")));
        }

        out.put("stepStatus", any ? STATUS_OK : STATUS_SKIPPED);
        return out;
    }

    /** Dry-run plan — reports which real service would be called without touching it. */
    private Map<String, Object> planStep(String step, UUID tenantId) {
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("step", step);
        plan.put("title", STEP_TITLES.get(step));
        switch (step) {
            case STEP_ONBOARD_PRODUCT -> {
                boolean cra = craEvidenceProvider.getIfAvailable() != null;
                plan.put("service", cra ? "CraNis2EvidenceService" : "CraPublicPortalMetaService");
                plan.put("calls", cra
                        ? List.of("syncProducts(forceSeed)", "syncObligations(forceSeed)", "readiness")
                        : List.of("sync(forceSeed)"));
                plan.put("available", cra || portalMetaProvider.getIfAvailable() != null);
            }
            case STEP_READINESS_GRADE -> {
                plan.put("service", "EuComplianceReadinessService");
                plan.put("calls", List.of("sync(forceSeed)", "snapshot(dryRun=false)", "readiness"));
                plan.put("available", readinessProvider.getIfAvailable() != null);
                plan.put("requires", "scorePercent present");
            }
            case STEP_ARTICLE_BIND -> {
                plan.put("service", "EuArticleTraceabilityService");
                plan.put("calls", List.of("sync(forceSeed)", "readiness", "summary"));
                plan.put("available", articleTraceProvider.getIfAvailable() != null);
                plan.put("requires", "bindingsHashed > 0");
            }
            case STEP_CLOSE_SLA_CVD -> {
                plan.put("service", "EuSlaBoardAlertService + CvdDisclosureService");
                plan.put("calls", List.of("evaluate(forceSeed)", "summary", "syncCases(forceSeed)", "readiness"));
                plan.put("available", slaAlertProvider.getIfAvailable() != null
                        || cvdProvider.getIfAvailable() != null);
            }
            case STEP_AUTHORITY_PACK -> {
                boolean nis2 = authorityPackProvider.getIfAvailable() != null;
                plan.put("service", nis2
                        ? "Nis2AuthorityNotificationPackService" : "DoraSupervisoryExportService");
                plan.put("calls", List.of("syncIncidents(forceSeed)", "generatePack(FULL)", "summary"));
                plan.put("available", nis2 || doraExportProvider.getIfAvailable() != null);
            }
            case STEP_SEAL_CAPSULE -> {
                plan.put("service", "SignedEvidenceCapsuleService");
                plan.put("calls", List.of("ensureKey", "seal(EU_READINESS)"));
                plan.put("available", capsuleProvider.getIfAvailable() != null);
            }
            case STEP_AIRGAP_FRESH -> {
                plan.put("service", "AirGapCatalogApplianceService");
                plan.put("calls", List.of("syncBundle(forceSeed)", "freshness"));
                plan.put("available", airGapProvider.getIfAvailable() != null);
                plan.put("requires", "freshnessStatus GREEN");
            }
            case STEP_PUBLIC_TRANSPARENCY -> {
                plan.put("service", "CraPublicPortalMetaService + CraPublicTransparencyIndexService");
                plan.put("calls", List.of("sync(forceSeed)", "readiness"));
                plan.put("available", portalMetaProvider.getIfAvailable() != null
                        || transparencyIndexProvider.getIfAvailable() != null);
            }
            default -> plan.put("available", false);
        }
        EuComplianceReadinessService readiness = readinessProvider.getIfAvailable();
        if (readiness != null) {
            Map<String, Object> live = readiness.readiness(tenantId);
            plan.put("currentScorePercent", live.get("scorePercent"));
            plan.put("currentGrade", live.get("grade"));
        }
        return plan;
    }

    // --- run/state helpers ---

    private EuGoldenPathRunEntity newRun(UUID tenantId, String actor) {
        EuGoldenPathRunEntity run = new EuGoldenPathRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setStatus("IN_PROGRESS");
        run.setActor(actor);
        run.setNextAction(nextActionFor(Set.of(), "manufacturer"));
        run.setCreatedAt(Instant.now());
        run.setUpdatedAt(Instant.now());
        return runRepository.save(run);
    }

    private EuGoldenPathRunEntity activeRun(UUID tenantId) {
        return tenantId == null
                ? runRepository.findFirstByStatusOrderByCreatedAtDesc("IN_PROGRESS").orElse(null)
                : runRepository.findFirstByTenantIdAndStatusOrderByCreatedAtDesc(tenantId, "IN_PROGRESS")
                        .orElse(null);
    }

    private EuGoldenPathRunEntity latestRun(UUID tenantId) {
        List<EuGoldenPathRunEntity> runs = runsFor(tenantId);
        return runs.isEmpty() ? null : runs.get(0);
    }

    private List<EuGoldenPathRunEntity> runsFor(UUID tenantId) {
        return tenantId == null
                ? runRepository.findAllByOrderByCreatedAtDesc()
                : runRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private Set<String> completedStepCodes(EuGoldenPathRunEntity run) {
        if (run == null) return Set.of();
        return completedFrom(stepResultRepository.findByRunIdOrderByCreatedAtAsc(run.getId()));
    }

    private static Set<String> completedFrom(List<EuGoldenPathStepResultEntity> results) {
        Set<String> done = new LinkedHashSet<>();
        for (EuGoldenPathStepResultEntity r : results) {
            if (STATUS_OK.equals(r.getStatus()) || STATUS_SKIPPED.equals(r.getStatus())) {
                done.add(r.getStepCode());
            }
        }
        return done;
    }

    private static String nextIncompleteStep(Set<String> completed) {
        for (String step : STEPS) {
            if (!completed.contains(step)) return step;
        }
        return null;
    }

    /** Wave 228/250/273 — role-flavored cues; path-complete points at week-ops-close. */
    private static String nextActionFor(Set<String> completed, String role) {
        String r = normalizeRoleCue(role);
        String next = nextIncompleteStep(completed);
        if (next == null) {
            return switch (r) {
                case "mssp" -> "Path complete — MSSP: POST /path/week-ops-close "
                        + "(isolation + acceptance + share) · gate?role=mssp";
                case "dora-fi" -> "Path complete — DORA-FI: POST /path/week-ops-close "
                        + "· sync supervisory packs · gate?role=dora-fi";
                default -> "Path complete — manufacturer: POST /path/week-ops-close · GET /counsel/pack · "
                        + "POST /qes-handoff/prepare · gate?role=manufacturer + evaluator-share";
            };
        }
        String base = "POST /advance to run " + next;
        return switch (r) {
            case "mssp" -> base + " (MSSP cue: keep portal customers + isolation drill green)";
            case "dora-fi" -> base + " (DORA-FI cue: supervisory pack readiness before share)";
            default -> base;
        };
    }

    private static String normalizeRoleCue(String role) {
        if (role == null || role.isBlank()) return "manufacturer";
        String r = role.trim().toLowerCase(Locale.ROOT);
        if ("mssp".equals(r) || "dora-fi".equals(r) || "manufacturer".equals(r)) return r;
        return "manufacturer";
    }

    private Map<String, Object> synthesizedStatus(UUID tenantId) {
        return synthesizedStatus(tenantId, "manufacturer");
    }

    private Map<String, Object> synthesizedStatus(UUID tenantId, String role) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runId", null);
        out.put("status", "NOT_STARTED");
        out.put("synthesized", true);
        out.put("currentStep", null);
        out.put("completedSteps", 0);
        out.put("totalSteps", STEPS.size());
        out.put("role", normalizeRoleCue(role));
        out.put("nextAction", nextActionFor(Set.of(), role));
        out.put("steps", stepRows(null, Set.of()));
        applyLiveReadiness(out, tenantId);
        out.put("wave", 228);
        out.put("cue", CUE);
        return out;
    }

    private Map<String, Object> statusView(EuGoldenPathRunEntity run,
                                           List<EuGoldenPathStepResultEntity> results,
                                           UUID tenantId) {
        return statusView(run, results, tenantId, "manufacturer");
    }

    private Map<String, Object> statusView(EuGoldenPathRunEntity run,
                                           List<EuGoldenPathStepResultEntity> results,
                                           UUID tenantId,
                                           String role) {
        Set<String> completed = completedFrom(results);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runId", run.getId().toString());
        out.put("status", run.getStatus());
        out.put("synthesized", false);
        out.put("currentStep", run.getCurrentStep());
        out.put("completedSteps", completed.size());
        out.put("totalSteps", STEPS.size());
        out.put("role", normalizeRoleCue(role));
        out.put("nextAction", nextActionFor(completed, role));
        out.put("steps", stepRowsFromResults(results, completed));
        out.put("startedAt", run.getCreatedAt() == null ? null : run.getCreatedAt().toString());
        out.put("updatedAt", run.getUpdatedAt() == null ? null : run.getUpdatedAt().toString());
        out.put("actor", run.getActor());
        applyLiveReadiness(out, tenantId);
        out.put("wave", 228);
        out.put("cue", CUE);
        return out;
    }

    private void applyLiveReadiness(Map<String, Object> out, UUID tenantId) {
        EuComplianceReadinessService svc = readinessProvider.getIfAvailable();
        if (svc == null) {
            out.put("scorePercent", null);
            out.put("grade", null);
            out.put("gapCount", null);
            return;
        }
        Map<String, Object> readiness = svc.readiness(tenantId);
        out.put("scorePercent", readiness.get("scorePercent"));
        out.put("grade", readiness.get("grade"));
        out.put("gapCount", readiness.get("gapCount"));
    }

    private static List<Map<String, Object>> stepRows(EuGoldenPathRunEntity run, Set<String> completed) {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (String step : STEPS) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("code", step);
            row.put("title", STEP_TITLES.get(step));
            row.put("order", STEPS.indexOf(step) + 1);
            row.put("status", completed.contains(step) ? "DONE" : "PENDING");
            rows.add(row);
        }
        return rows;
    }

    private List<Map<String, Object>> stepRowsFromResults(List<EuGoldenPathStepResultEntity> results,
                                                          Set<String> completed) {
        Map<String, EuGoldenPathStepResultEntity> latest = new LinkedHashMap<>();
        for (EuGoldenPathStepResultEntity r : results) {
            latest.put(r.getStepCode(), r);
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        for (String step : STEPS) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("code", step);
            row.put("title", STEP_TITLES.get(step));
            row.put("order", STEPS.indexOf(step) + 1);
            EuGoldenPathStepResultEntity r = latest.get(step);
            if (r == null) {
                row.put("status", "PENDING");
                row.put("result", null);
            } else {
                row.put("status", completed.contains(step) ? "DONE" : r.getStatus());
                row.put("stepStatus", r.getStatus());
                row.put("completedAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
                row.put("result", parseJson(r.getResultJson()));
            }
            rows.add(row);
        }
        return rows;
    }

    private static Map<String, Object> runView(EuGoldenPathRunEntity r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId().toString());
        m.put("status", r.getStatus());
        m.put("currentStep", r.getCurrentStep());
        m.put("nextAction", r.getNextAction());
        m.put("actor", r.getActor());
        m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
        m.put("updatedAt", r.getUpdatedAt() == null ? null : r.getUpdatedAt().toString());
        return m;
    }

    private static String buildNarrative(Map<String, Object> openCounts,
                                         Map<String, Object> pathStatus,
                                         int totalOpen,
                                         int openSteps) {
        StringBuilder sb = new StringBuilder();
        sb.append("EU week-ops: ");
        if (totalOpen == 0) {
            sb.append("no open SLA alerts, trend alerts, article gaps, stale air-gap catalogs, "
                    + "stale isolation drills, stale acceptance runs, pending QES returns, "
                    + "or stale evaluator shares. ");
        } else {
            sb.append(intVal(openCounts.get("slaAlertsOpen"))).append(" SLA board alert(s) open, ")
                    .append(intVal(openCounts.get("trendAlertsOpen"))).append(" trend alert(s) open, ")
                    .append(intVal(openCounts.get("articleGapCount"))).append(" article evidence gap(s), ")
                    .append(intVal(openCounts.get("airGapStaleCount"))).append(" stale air-gap catalog(s), ")
                    .append(intVal(openCounts.get("isolationDrillOpen")))
                    .append(" isolation drill cue(s) open, ")
                    .append(intVal(openCounts.get("acceptanceOpen")))
                    .append(" acceptance freshness cue(s) open, ")
                    .append(intVal(openCounts.get("qesReturnOpen")))
                    .append(" QES return cue(s) open, ")
                    .append(intVal(openCounts.get("evaluatorShareOpen")))
                    .append(" evaluator share cue(s) open. ");
        }
        sb.append("Readiness ")
                .append(pathStatus.get("scorePercent") == null ? "—" : pathStatus.get("scorePercent") + "%")
                .append(" (grade ")
                .append(pathStatus.get("grade") == null ? "—" : pathStatus.get("grade"))
                .append("). ");
        if (intVal(openCounts.get("isolationDrillOpen")) > 0) {
            sb.append("Re-run POST /mssp/portal/isolation-drill when drill is missing, failing, or older than 7 days. ");
        }
        if (intVal(openCounts.get("acceptanceOpen")) > 0) {
            sb.append("Re-run POST /proof/reference-acceptance when acceptance is missing, failing, or older than 7 days. ");
        }
        if (intVal(openCounts.get("qesReturnOpen")) > 0) {
            sb.append("Record QES return via POST /qes-handoff/{id}/return for SENT packs. ");
        }
        if (intVal(openCounts.get("evaluatorShareOpen")) > 0) {
            sb.append("Refresh evaluator share via POST /proof/evaluator-share when missing, failing, or older than 7 days. ");
        }
        if (intVal(openCounts.get("isolationDrillOpen")) > 0
                || intVal(openCounts.get("acceptanceOpen")) > 0
                || intVal(openCounts.get("evaluatorShareOpen")) > 0) {
            sb.append("Or POST /path/week-ops-close to run isolation + acceptance + share in one call. ");
        }
        if (openSteps == 0) {
            sb.append("Golden path is complete for this run.");
        } else {
            sb.append(openSteps).append(" golden path step(s) remain — ")
                    .append(pathStatus.get("nextAction")).append(".");
        }
        return sb.toString();
    }

    // --- helpers ---

    private static String normalizeStep(String raw) {
        String step = raw.trim().toUpperCase(Locale.ROOT);
        if (!STEPS.contains(step)) {
            throw new IllegalArgumentException("step must be one of " + STEPS);
        }
        return step;
    }

    private static boolean flag(Map<String, Object> body, String key, boolean defaultValue) {
        if (body == null || body.get(key) == null) return defaultValue;
        Object v = body.get(key);
        if (v instanceof Boolean b) return b;
        return Boolean.parseBoolean(String.valueOf(v).trim());
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String v = String.valueOf(body.get(key)).trim();
        return v.isBlank() ? null : v;
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try {
            return (int) Double.parseDouble(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object v) {
        if (v instanceof Map<?, ?> m) return (Map<String, Object>) m;
        return Map.of();
    }

    private static Map<String, Object> parseJson(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return MAPPER.readValue(json, new TypeReference<Map<String, Object>>() { });
        } catch (Exception e) {
            return Map.of("raw", json);
        }
    }

    private static String toJson(Object o) {
        try {
            return MAPPER.writeValueAsString(o);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static String truncate(String json, int max) {
        if (json == null) return "{}";
        return json.length() <= max ? json : json.substring(0, max - 3) + "...";
    }
}
