package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuEvaluatorShareRunEntity;
import com.vulnscan.core.entity.EuLeadershipProofAlertEntity;
import com.vulnscan.core.entity.EuLeadershipProofAlertSyncRunEntity;
import com.vulnscan.core.entity.EuLeadershipProofCapsuleLinkEntity;
import com.vulnscan.core.entity.EuLeadershipProofCapsuleSyncRunEntity;
import com.vulnscan.core.entity.EuLeadershipProofSnapshotEntity;
import com.vulnscan.core.entity.EuReferenceAcceptanceRunEntity;
import com.vulnscan.core.repository.EuEvaluatorShareRunRepository;
import com.vulnscan.core.repository.EuLeadershipProofAlertRepository;
import com.vulnscan.core.repository.EuLeadershipProofAlertSyncRunRepository;
import com.vulnscan.core.repository.EuLeadershipProofCapsuleLinkRepository;
import com.vulnscan.core.repository.EuLeadershipProofCapsuleSyncRunRepository;
import com.vulnscan.core.repository.EuLeadershipProofSnapshotRepository;
import com.vulnscan.core.repository.EuReferenceAcceptanceRunRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.external.AirGapCatalogApplianceService;
import com.vulnscan.engine.external.AirGapTrustRootService;
import com.vulnscan.engine.mssp.MsspPortalService;
import com.vulnscan.engine.notify.NotificationChannelService;
import com.vulnscan.engine.tenant.TenantAccessGuard;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Waves 203–220 — EU leadership proof dashboard + history, threshold gate,
 * capsule seal bridge, grade-drop alerts, reference acceptance, evaluator share.
 * Not a Gartner MQ claim / not a certification product / not PagerDuty SaaS.
 */
@Service
public class EuLeadershipProofService {

    public static final String CUE =
            "EU leadership proof dashboard lite — not a Gartner MQ claim / not a certification product";
    public static final String OPS_CUE =
            "EU leadership proof ops lite — not a Gartner MQ claim / not PagerDuty SaaS / not eIDAS";
    public static final int WAVE = 203;
    public static final int SHARE_WAVE = 248;
    public static final int PROOF_WAVE = 246;

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final double SCORE_DROP_POINTS = 5.0;

    private final ObjectProvider<EuGoldenPathService> pathProvider;
    private final ObjectProvider<EuArticleTraceabilityService> articleProvider;
    private final ObjectProvider<AirGapCatalogApplianceService> airGapProvider;
    private final ObjectProvider<MsspPortalService> msspPortalProvider;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider;
    private final ObjectProvider<EuCounselPackService> counselProvider;
    private final ObjectProvider<EuQesHandoffService> qesProvider;
    private final ObjectProvider<AirGapTrustRootService> airGapTrustProvider;
    private final TenantAccessGuard tenantAccessGuard;
    private final EuLeadershipProofSnapshotRepository snapshotRepository;
    private final EuLeadershipProofAlertRepository alertRepository;
    private final EuLeadershipProofAlertSyncRunRepository alertSyncRunRepository;
    private final EuLeadershipProofCapsuleLinkRepository capsuleLinkRepository;
    private final EuLeadershipProofCapsuleSyncRunRepository capsuleSyncRunRepository;
    private final EuReferenceAcceptanceRunRepository acceptanceRunRepository;
    private final EuEvaluatorShareRunRepository evaluatorShareRunRepository;
    private final AuditService auditService;
    private final NotificationChannelService notificationChannelService;

    public EuLeadershipProofService(ObjectProvider<EuGoldenPathService> pathProvider,
                                    ObjectProvider<EuArticleTraceabilityService> articleProvider,
                                    ObjectProvider<AirGapCatalogApplianceService> airGapProvider,
                                    ObjectProvider<MsspPortalService> msspPortalProvider,
                                    ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider,
                                    ObjectProvider<EuCounselPackService> counselProvider,
                                    ObjectProvider<EuQesHandoffService> qesProvider,
                                    ObjectProvider<AirGapTrustRootService> airGapTrustProvider,
                                    TenantAccessGuard tenantAccessGuard,
                                    EuLeadershipProofSnapshotRepository snapshotRepository,
                                    EuLeadershipProofAlertRepository alertRepository,
                                    EuLeadershipProofAlertSyncRunRepository alertSyncRunRepository,
                                    EuLeadershipProofCapsuleLinkRepository capsuleLinkRepository,
                                    EuLeadershipProofCapsuleSyncRunRepository capsuleSyncRunRepository,
                                    EuReferenceAcceptanceRunRepository acceptanceRunRepository,
                                    EuEvaluatorShareRunRepository evaluatorShareRunRepository,
                                    AuditService auditService,
                                    @Autowired(required = false) NotificationChannelService notificationChannelService) {
        this.pathProvider = pathProvider;
        this.articleProvider = articleProvider;
        this.airGapProvider = airGapProvider;
        this.msspPortalProvider = msspPortalProvider;
        this.capsuleServiceProvider = capsuleServiceProvider;
        this.counselProvider = counselProvider;
        this.qesProvider = qesProvider;
        this.airGapTrustProvider = airGapTrustProvider;
        this.tenantAccessGuard = tenantAccessGuard;
        this.snapshotRepository = snapshotRepository;
        this.alertRepository = alertRepository;
        this.alertSyncRunRepository = alertSyncRunRepository;
        this.capsuleLinkRepository = capsuleLinkRepository;
        this.capsuleSyncRunRepository = capsuleSyncRunRepository;
        this.acceptanceRunRepository = acceptanceRunRepository;
        this.evaluatorShareRunRepository = evaluatorShareRunRepository;
        this.auditService = auditService;
        this.notificationChannelService = notificationChannelService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> proof(UUID tenantId) {
        Map<String, Object> path = pathBlock(tenantId);
        Map<String, Object> articles = articleBlock(tenantId);
        Map<String, Object> airGap = airGapBlock(tenantId);
        Map<String, Object> mssp = msspIsolationSelfTest(tenantId);

        double pathPct = dbl(path.get("pathCompletionPercent"));
        double articlePct = dbl(articles.get("articleCoveragePercent"));
        double airGapPct = dbl(airGap.get("freshnessPercent"));
        double isolationPct = Boolean.TRUE.equals(mssp.get("pass")) ? 100.0 : 0.0;
        double composite = round((pathPct + articlePct + airGapPct + isolationPct) / 4.0);

        List<String> gaps = new ArrayList<>();
        if (pathPct < 100.0) gaps.add("Golden path incomplete — advance remaining steps");
        if (articlePct < 80.0) gaps.add("Article evidence coverage below 80%");
        if (!"GREEN".equals(airGap.get("freshnessStatus"))) gaps.add("Air-gap catalog freshness not green");
        if (!Boolean.TRUE.equals(mssp.get("pass"))) gaps.add("MSSP isolation self-test failed or unavailable");

        Map<String, Object> acceptance = acceptanceBlock(tenantId);
        if (Boolean.TRUE.equals(acceptance.get("acceptanceOpen"))) {
            gaps.add("Reference acceptance missing, failing, or older than 7 days");
        }

        // Wave 246 — QES/receipt excerpts on proof board (parity with evaluator share)
        Map<String, Object> qesReturn = qesReturnExcerpt(tenantId);
        Map<String, Object> airGapReceipt = airGapReceiptExcerpt(tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("compositeScorePercent", composite);
        out.put("grade", gradeFor(composite));
        out.put("pathCompletionPercent", pathPct);
        out.put("articleCoveragePercent", articlePct);
        out.put("airGapFreshnessPercent", airGapPct);
        out.put("airGapFreshnessStatus", airGap.get("freshnessStatus"));
        out.put("msspIsolationPass", mssp.get("pass"));
        out.put("msspIsolation", mssp);
        out.put("msspIsolationDrillAt", mssp.get("drillCreatedAt"));
        out.put("msspIsolationDrillAgeHours", mssp.get("drillAgeHours"));
        out.put("bindingsHashed", articles.get("bindingsHashed"));
        out.put("acceptancePass", acceptance.get("acceptancePass"));
        out.put("acceptanceAgeHours", acceptance.get("acceptanceAgeHours"));
        out.put("acceptanceOpen", acceptance.get("acceptanceOpen"));
        out.put("acceptanceAt", acceptance.get("acceptanceAt"));
        out.put("acceptance", acceptance);
        out.put("qesReturn", qesReturn);
        out.put("airGapReceipt", airGapReceipt);
        // Wave 261 — operator cues for counsel pack + offline verify
        out.put("counselPackHref", "/api/v1/compliance/eu/counsel-pack/export");
        out.put("offlineVerifyCue", "./samples/poc/capsule-verify.sh --local export.json");
        // Wave 276 — durable last week-ops close cue (skipAcceptance share)
        out.put("lastCloseShare", lastCloseShareBlock(tenantId));
        out.put("path", path);
        out.put("articles", articles);
        out.put("airGap", airGap);
        out.put("gaps", gaps);
        out.put("gapCount", gaps.size());
        out.put("checkedAt", Instant.now().toString());
        out.put("wave", PROOF_WAVE);
        out.put("cue", CUE);
        return out;
    }

    /** Wave 204/208 — ops summary for Control Center deepen. */
    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        Map<String, Object> live = proof(tenantId);
        List<EuLeadershipProofSnapshotEntity> snaps = snapshotsFor(tenantId);
        Map<String, Object> alertSum = alertSummary(tenantId);
        Map<String, Object> capsuleSum = capsuleSummary(tenantId);
        Map<String, Object> out = new LinkedHashMap<>(live);
        out.put("snapshotCount", snaps.size());
        out.put("latestSnapshot", snaps.isEmpty() ? null : snapshotView(snaps.get(0)));
        out.put("openProofAlerts", alertSum.get("open"));
        out.put("proofAlertsTotal", alertSum.get("total"));
        out.put("capsuleLinks", capsuleSum.get("total"));
        out.put("capsuleLinked", capsuleSum.get("linked"));
        out.put("opsWave", PROOF_WAVE);
        out.put("cue", OPS_CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<EuLeadershipProofSnapshotEntity> snaps = snapshotsFor(tenantId);
        SignedEvidenceCapsuleService capsules = capsuleServiceProvider.getIfAvailable();
        Map<String, Object> capsuleReady = capsules != null
                ? capsules.readiness(tenantId) : Map.of("keysActive", false);
        List<String> gaps = new ArrayList<>();
        if (snaps.isEmpty()) gaps.add("No proof snapshots — POST /snapshot or evaluate forceSeed");
        if (snaps.size() < 2) gaps.add("Need ≥2 snapshots before grade-drop evaluate");
        if (!Boolean.TRUE.equals(capsuleReady.get("keysActive"))) {
            gaps.add("Ensure evidence signing key before sealing proof capsules");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("snapshotCount", snaps.size());
        out.put("canEvaluateAlerts", snaps.size() >= 2);
        out.put("keysActive", capsuleReady.get("keysActive"));
        out.put("canSeal", capsules != null && !snaps.isEmpty());
        out.put("openProofAlerts", alertSummary(tenantId).get("open"));
        out.put("gaps", gaps);
        out.put("wave", PROOF_WAVE);
        out.put("cue", OPS_CUE);
        return out;
    }

    // --- Wave 204: history snapshots ---

    @Transactional(readOnly = true)
    public Map<String, Object> history(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuLeadershipProofSnapshotEntity s : snapshotsFor(tenantId)) {
            items.add(snapshotView(s));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 204);
        out.put("cue", "EU leadership proof history lite — not a time-series SaaS");
        return out;
    }

    @Transactional
    public Map<String, Object> snapshot(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        String roleCue = str(body, "roleCue", "default");
        Map<String, Object> live = proof(tenantId);
        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("wouldPersist", true);
            out.put("preview", live);
            out.put("wave", 204);
            out.put("cue", "Snapshot dry-run — set dryRun:false to persist");
            return out;
        }
        EuLeadershipProofSnapshotEntity e = persistSnapshot(tenantId, roleCue, live, Instant.now());
        auditService.record("EU_PROOF_SNAPSHOT", actor, "EuLeadershipProofSnapshot",
                e.getId().toString(), "grade=" + e.getGrade() + " score=" + e.getCompositeScorePercent(), tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", false);
        out.put("snapshot", snapshotView(e));
        out.put("wave", 204);
        out.put("cue", "EU leadership proof history lite — not a time-series SaaS");
        return out;
    }

    // --- Wave 205: reference threshold gate ---

    @Transactional(readOnly = true)
    public Map<String, Object> gate(UUID tenantId, String role) {
        return gate(tenantId, role, false);
    }

    /**
     * Wave 252 — when {@code refreshingAcceptance} is true (called from reference-acceptance),
     * skip the prior-run freshness fail so a new acceptance can recover from stale/failed history.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> gate(UUID tenantId, String role, boolean refreshingAcceptance) {
        String r = normalizeRole(role);
        Map<String, Object> thresholds = thresholdsFor(r);
        Map<String, Object> live = proof(tenantId);
        List<Map<String, Object>> checks = new ArrayList<>();
        List<String> failures = new ArrayList<>();

        String minGrade = String.valueOf(thresholds.get("minGrade"));
        String grade = String.valueOf(live.get("grade"));
        boolean gradeOk = gradeOrdinal(grade) >= gradeOrdinal(minGrade);
        checks.add(check("minGrade", minGrade, grade, gradeOk));
        if (!gradeOk) failures.add("grade " + grade + " below min " + minGrade);

        double minScore = dbl(thresholds.get("minScorePercent"));
        double score = dbl(live.get("compositeScorePercent"));
        boolean scoreOk = score + 1e-9 >= minScore;
        checks.add(check("minScorePercent", minScore, score, scoreOk));
        if (!scoreOk) failures.add("score " + score + " below min " + minScore);

        double minPath = dbl(thresholds.get("minPathCompletionPercent"));
        double pathPct = dbl(live.get("pathCompletionPercent"));
        boolean pathOk = pathPct + 1e-9 >= minPath;
        checks.add(check("minPathCompletionPercent", minPath, pathPct, pathOk));
        if (!pathOk) failures.add("path " + pathPct + "% below min " + minPath);

        String wantFresh = String.valueOf(thresholds.get("airGapFreshness"));
        String gotFresh = String.valueOf(live.get("airGapFreshnessStatus"));
        boolean freshOk = wantFresh.equalsIgnoreCase(gotFresh);
        checks.add(check("airGapFreshness", wantFresh, gotFresh, freshOk));
        if (!freshOk) failures.add("air-gap freshness " + gotFresh + " != " + wantFresh);

        boolean wantIso = Boolean.TRUE.equals(thresholds.get("msspIsolationPass"));
        boolean gotIso = Boolean.TRUE.equals(live.get("msspIsolationPass"));
        boolean isoOk = !wantIso || gotIso;
        checks.add(check("msspIsolationPass", wantIso, gotIso, isoOk));
        if (!isoOk) failures.add("MSSP isolation self-test failed");

        int maxGaps = intVal(thresholds.get("maxArticleGaps"));
        int articleGaps = intVal(((Map<?, ?>) live.getOrDefault("articles", Map.of())).get("gapCount"));
        // Prefer article gapCount; fall back to proof gapCount when articles block unavailable
        if (articleGaps == 0 && live.get("articles") instanceof Map<?, ?> arts
                && !Boolean.TRUE.equals(arts.get("available"))) {
            articleGaps = intVal(live.get("gapCount"));
        }
        boolean gapsOk = articleGaps <= maxGaps;
        checks.add(check("maxArticleGaps", maxGaps, articleGaps, gapsOk));
        if (!gapsOk) failures.add("article gaps " + articleGaps + " > max " + maxGaps);

        // Wave 216 — hashed article bindings floor
        int minHashed = intVal(thresholds.get("minBindingsHashed"));
        int hashed = 0;
        EuArticleTraceabilityService articleSvc = articleProvider.getIfAvailable();
        if (articleSvc != null) {
            hashed = intVal(articleSvc.summary(tenantId).get("bindingsHashed"));
        }
        boolean hashedOk = hashed >= minHashed;
        checks.add(check("minBindingsHashed", minHashed, hashed, hashedOk));
        if (!hashedOk) failures.add("hashed bindings " + hashed + " < min " + minHashed);

        // Wave 216 — MSSP portal customer book when required
        int requireCustomers = intVal(thresholds.get("requirePortalCustomers"));
        int portalCustomers = 0;
        if (requireCustomers > 0) {
            MsspPortalService portal = msspPortalProvider.getIfAvailable();
            if (portal != null) {
                portalCustomers = intVal(portal.summary(tenantId).get("customers"));
            }
            boolean customersOk = portalCustomers >= requireCustomers;
            checks.add(check("requirePortalCustomers", requireCustomers, portalCustomers, customersOk));
            if (!customersOk) {
                failures.add("portal customers " + portalCustomers + " < required " + requireCustomers);
            }
        }

        // Wave 239/252 — acceptance freshness (bootstrap + refresh-in-progress do not fail gate)
        boolean requireAcceptanceFresh = Boolean.TRUE.equals(thresholds.get("requireAcceptanceFresh"));
        int maxAcceptanceAge = thresholds.get("maxAcceptanceAgeHours") == null
                ? 168 : intVal(thresholds.get("maxAcceptanceAgeHours"));
        int acceptanceAgeHours = intVal(live.get("acceptanceAgeHours"));
        boolean acceptanceAvailable = acceptanceAgeHours >= 0;
        boolean acceptancePassLive = Boolean.TRUE.equals(live.get("acceptancePass"));
        boolean acceptanceOpenLive = Boolean.TRUE.equals(live.get("acceptanceOpen"));
        boolean acceptanceFreshOk = refreshingAcceptance
                || !requireAcceptanceFresh
                || !acceptanceAvailable
                || (acceptancePassLive && !acceptanceOpenLive
                && (maxAcceptanceAge < 0 || acceptanceAgeHours <= maxAcceptanceAge));
        if (requireAcceptanceFresh) {
            checks.add(check("requireAcceptanceFresh", true,
                    refreshingAcceptance ? "REFRESHING"
                            : (acceptanceAvailable
                            ? ("pass=" + acceptancePassLive + " open=" + acceptanceOpenLive
                            + " ageH=" + acceptanceAgeHours)
                            : "NONE"),
                    acceptanceFreshOk));
            if (!acceptanceFreshOk) {
                failures.add("reference acceptance missing freshness (pass + ≤"
                        + maxAcceptanceAge + "h window)");
            }
        }

        // Wave 239 — optional dual-host transfer receipt floor (manufacturer)
        boolean requireReceipt = Boolean.TRUE.equals(thresholds.get("requireAirGapReceipt"));
        boolean receiptAvailable = false;
        if (requireReceipt) {
            AirGapTrustRootService trust = airGapTrustProvider.getIfAvailable();
            if (trust != null) {
                try {
                    Map<String, Object> receipts = trust.receipts(tenantId, 1);
                    Object items = receipts.get("items");
                    receiptAvailable = items instanceof List<?> l && !l.isEmpty();
                } catch (Exception ignored) { }
            }
            checks.add(check("requireAirGapReceipt", true, receiptAvailable, receiptAvailable));
            if (!receiptAvailable) {
                failures.add("air-gap transfer receipt required — POST /integrations/airgap/transfer-receipts");
            }
        }

        boolean pass = failures.isEmpty();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("role", r);
        out.put("pass", pass);
        out.put("failures", failures);
        out.put("failureCount", failures.size());
        out.put("checks", checks);
        out.put("thresholds", thresholds);
        Map<String, Object> liveView = new LinkedHashMap<>();
        liveView.put("grade", grade);
        liveView.put("compositeScorePercent", score);
        liveView.put("pathCompletionPercent", pathPct);
        liveView.put("airGapFreshnessStatus", gotFresh);
        liveView.put("msspIsolationPass", gotIso);
        liveView.put("articleGapCount", articleGaps);
        liveView.put("bindingsHashed", hashed);
        liveView.put("portalCustomers", portalCustomers);
        liveView.put("acceptancePass", live.get("acceptancePass"));
        liveView.put("acceptanceAgeHours", live.get("acceptanceAgeHours"));
        liveView.put("acceptanceOpen", live.get("acceptanceOpen"));
        liveView.put("airGapReceiptAvailable", requireReceipt ? receiptAvailable : null);
        out.put("live", liveView);
        out.put("wave", 239);
        out.put("cue", "EU reference threshold gate lite — mirrors samples/reference/*/expected-thresholds.json");
        return out;
    }

    // --- Wave 206: proof → capsule seal ---

    @Transactional(readOnly = true)
    public Map<String, Object> listCapsules(UUID tenantId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuLeadershipProofCapsuleLinkEntity link : capsuleLinksFor(tenantId)) {
            if (st != null && !st.equals(link.getStatus())) continue;
            items.add(capsuleLinkView(link));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 206);
        out.put("cue", "EU proof capsule seal bridge lite — not SOAR / not eIDAS");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> capsuleSummary(UUID tenantId) {
        List<EuLeadershipProofCapsuleLinkEntity> all = capsuleLinksFor(tenantId);
        int linked = 0, failed = 0;
        for (EuLeadershipProofCapsuleLinkEntity l : all) {
            if ("FAILED".equals(l.getStatus())) failed++;
            else linked++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("linked", linked);
        out.put("failed", failed);
        out.put("recentRuns", recentCapsuleRuns(tenantId, 5));
        out.put("wave", 206);
        out.put("cue", "EU proof capsule seal bridge lite — not SOAR / not eIDAS");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> capsuleReadiness(UUID tenantId) {
        SignedEvidenceCapsuleService capsuleService = capsuleServiceProvider.getIfAvailable();
        Map<String, Object> capsuleReady = capsuleService != null
                ? capsuleService.readiness(tenantId) : Map.of("keysActive", false);
        List<EuLeadershipProofSnapshotEntity> snaps = snapshotsFor(tenantId);
        List<String> gaps = new ArrayList<>();
        if (!Boolean.TRUE.equals(capsuleReady.get("keysActive"))) {
            gaps.add("Ensure evidence signing key before sealing");
        }
        if (snaps.isEmpty()) gaps.add("No proof snapshots — POST /snapshot first");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("keysActive", capsuleReady.get("keysActive"));
        out.put("snapshotCount", snaps.size());
        out.put("linkCount", capsuleLinksFor(tenantId).size());
        out.put("canSeal", capsuleService != null && !snaps.isEmpty());
        out.put("gaps", gaps);
        out.put("wave", 206);
        out.put("cue", "EU proof capsule seal bridge lite — not SOAR / not eIDAS");
        return out;
    }

    @Transactional
    public Map<String, Object> sealCapsule(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        UUID snapshotId = parseUuid(body, "snapshotId");
        EuLeadershipProofSnapshotEntity snap = resolveSnapshot(tenantId, snapshotId);
        if (snap == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("sealed", false);
            out.put("reason", "no proof snapshot — POST /snapshot or forceSeed via alerts/evaluate");
            out.put("dryRun", dryRun);
            out.put("wave", 206);
            out.put("cue", "EU proof capsule seal bridge lite — not SOAR / not eIDAS");
            return out;
        }
        SignedEvidenceCapsuleService capsuleService = requireCapsuleService();
        capsuleService.ensureKey(tenantId, actor);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("kind", "eu-leadership-proof");
        payload.put("snapshotId", snap.getId().toString());
        payload.put("grade", snap.getGrade());
        payload.put("compositeScorePercent", snap.getCompositeScorePercent());
        payload.put("pathCompletionPercent", snap.getPathCompletionPercent());
        payload.put("articleCoveragePercent", snap.getArticleCoveragePercent());
        payload.put("airGapFreshnessStatus", snap.getAirGapFreshnessStatus());
        payload.put("msspIsolationPass", snap.isMsspIsolationPass());
        payload.put("gapCount", snap.getGapCount());
        payload.put("roleCue", snap.getRoleCue());
        Map<String, Object> sealBody = new LinkedHashMap<>();
        sealBody.put("capsuleType", "PROOF");
        sealBody.put("dryRun", dryRun);
        sealBody.put("sourceId", snap.getId().toString());
        sealBody.put("payload", payload);
        Map<String, Object> sealResult = capsuleService.seal(sealBody, tenantId, actor);
        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>(sealResult);
            out.put("snapshotId", snap.getId().toString());
            out.put("wouldLink", true);
            out.put("wave", 206);
            out.put("cue", "Seal dry-run — set dryRun:false to persist capsule link");
            return out;
        }
        UUID capsuleId = parseUuid(sealResult, "id");
        if (capsuleId == null) throw new IllegalStateException("seal did not return capsule id");
        EuLeadershipProofCapsuleLinkEntity link = new EuLeadershipProofCapsuleLinkEntity();
        link.setId(UUID.randomUUID());
        link.setTenantId(tenantId);
        link.setSnapshotId(snap.getId());
        link.setCapsuleId(capsuleId);
        link.setRemoteId(sealResult.get("remoteId") == null ? null : String.valueOf(sealResult.get("remoteId")));
        link.setStatus("LINKED");
        link.setDetail("grade=" + snap.getGrade() + " score=" + snap.getCompositeScorePercent());
        link.setCreatedAt(Instant.now());
        capsuleLinkRepository.save(link);
        auditService.record("EU_PROOF_CAPSULE_SEAL", actor, "EuLeadershipProofCapsuleLink",
                link.getId().toString(), "snapshot=" + snap.getId() + " capsule=" + capsuleId, tenantId);
        Map<String, Object> out = new LinkedHashMap<>(sealResult);
        out.put("sealed", true);
        out.put("snapshotId", snap.getId().toString());
        out.put("link", capsuleLinkView(link));
        out.put("wave", 206);
        out.put("cue", "EU proof capsule seal bridge lite — not SOAR / not eIDAS");
        return out;
    }

    @Transactional
    public Map<String, Object> syncCapsules(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSnapshot = body == null || body.get("forceSnapshot") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSnapshot")));
        if (forceSnapshot && !dryRun) {
            snapshot(Map.of("dryRun", false, "roleCue", "capsule-sync"), tenantId, actor);
        }
        Map<String, Object> sealResult;
        int sealed = 0;
        if (dryRun) {
            sealResult = sealCapsule(Map.of("dryRun", true), tenantId, actor);
        } else {
            requireCapsuleService().ensureKey(tenantId, actor);
            sealResult = sealCapsule(Map.of("dryRun", false), tenantId, actor);
            sealed = Boolean.TRUE.equals(sealResult.get("sealed")) ? 1 : 0;
            EuLeadershipProofCapsuleSyncRunEntity run = new EuLeadershipProofCapsuleSyncRunEntity();
            run.setId(UUID.randomUUID());
            run.setTenantId(tenantId);
            run.setMode(forceSnapshot ? "bridge-forceSnapshot" : "bridge-sync");
            run.setDryRun(false);
            run.setSealed(sealed);
            run.setDetail("sealed=" + sealed);
            run.setActor(actor);
            run.setCreatedAt(Instant.now());
            capsuleSyncRunRepository.save(run);
            auditService.record("EU_PROOF_CAPSULE_SYNC", actor, "EuLeadershipProofCapsuleSyncRun",
                    run.getId().toString(), "sealed=" + sealed, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", forceSnapshot ? "bridge-forceSnapshot" : "bridge-sync");
        out.put("sealed", sealed);
        out.put("seal", sealResult);
        out.put("wave", 206);
        out.put("cue", dryRun ? "Capsule sync dry-run — set dryRun:false to seal" : OPS_CUE);
        return out;
    }

    // --- Wave 207: grade-drop alerts ---

    @Transactional(readOnly = true)
    public Map<String, Object> listAlerts(UUID tenantId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuLeadershipProofAlertEntity a : alertsFor(tenantId)) {
            if (st != null && !st.equals(a.getStatus())) continue;
            items.add(alertView(a));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 207);
        out.put("cue", "EU proof grade-drop alerts lite — not PagerDuty SaaS / not SIEM");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> alertSummary(UUID tenantId) {
        List<EuLeadershipProofAlertEntity> all = alertsFor(tenantId);
        int open = 0, acked = 0, closed = 0;
        int gradeDrop = 0, scoreDrop = 0, thresholdFail = 0;
        for (EuLeadershipProofAlertEntity a : all) {
            switch (a.getStatus() == null ? "OPEN" : a.getStatus()) {
                case "ACKED" -> acked++;
                case "CLOSED" -> closed++;
                default -> open++;
            }
            switch (a.getAlertType() == null ? "" : a.getAlertType()) {
                case "PROOF_GRADE_DROP" -> gradeDrop++;
                case "PROOF_SCORE_DROP" -> scoreDrop++;
                case "THRESHOLD_FAIL" -> thresholdFail++;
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
        out.put("thresholdFail", thresholdFail);
        out.put("recentRuns", recentAlertRuns(tenantId, 5));
        out.put("wave", 207);
        out.put("cue", "EU proof grade-drop alerts lite — not PagerDuty SaaS / not SIEM");
        return out;
    }

    @Transactional
    public Map<String, Object> evaluateAlerts(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = flag(body, "forceSeed", false);
        String role = str(body, "role", "manufacturer");

        EuLeadershipProofSnapshotEntity current;
        EuLeadershipProofSnapshotEntity previous;
        if (forceSeed) {
            Instant now = Instant.now();
            Map<String, Object> high = syntheticProof("A", 92.0, 100.0, 90.0, "GREEN", true, 0);
            Map<String, Object> low = syntheticProof("C", 72.0, 83.0, 70.0, "AMBER", true, 2);
            previous = persistSnapshot(tenantId, "forceSeed-prev", high, now.minusSeconds(3600));
            current = persistSnapshot(tenantId, "forceSeed-curr", low, now);
        } else {
            List<EuLeadershipProofSnapshotEntity> snaps = snapshotsFor(tenantId);
            if (snaps.size() < 2) {
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("dryRun", dryRun);
                out.put("evaluated", false);
                out.put("reason", "need at least 2 proof snapshots — POST /snapshot twice or forceSeed");
                out.put("snapshotCount", snaps.size());
                out.put("wave", 207);
                out.put("cue", "EU proof grade-drop alerts lite — not PagerDuty SaaS / not SIEM");
                return out;
            }
            current = snaps.get(0);
            previous = snaps.get(1);
        }

        List<Map<String, Object>> planned = planAlerts(previous, current);
        Map<String, Object> gateResult = gate(tenantId, role);
        if (!Boolean.TRUE.equals(gateResult.get("pass"))) {
            Map<String, Object> tf = new LinkedHashMap<>();
            tf.put("alertType", "THRESHOLD_FAIL");
            tf.put("previousGrade", previous.getGrade());
            tf.put("currentGrade", current.getGrade());
            tf.put("previousScore", previous.getCompositeScorePercent());
            tf.put("currentScore", current.getCompositeScorePercent());
            tf.put("detail", "Reference gate failed for role=" + normalizeRole(role)
                    + " failures=" + gateResult.get("failureCount"));
            planned.add(tf);
        }

        List<Map<String, Object>> created = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> p : planned) {
                created.add(alertView(persistAlert(tenantId, p)));
            }
            EuLeadershipProofAlertSyncRunEntity run = new EuLeadershipProofAlertSyncRunEntity();
            run.setId(UUID.randomUUID());
            run.setTenantId(tenantId);
            run.setMode(forceSeed ? "alerts-forceSeed" : "alerts-evaluate");
            run.setDryRun(false);
            run.setAlertsCreated(created.size());
            run.setDetail("planned=" + planned.size() + " created=" + created.size());
            run.setActor(actor);
            run.setCreatedAt(Instant.now());
            alertSyncRunRepository.save(run);
            auditService.record("EU_PROOF_ALERT_EVALUATE", actor, "EuLeadershipProofAlert",
                    null, "created=" + created.size(), tenantId);
        } else {
            created.addAll(planned);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("evaluated", true);
        out.put("forceSeed", forceSeed);
        out.put("alertsCreated", dryRun ? 0 : created.size());
        out.put("planned", planned.size());
        out.put("items", created);
        out.put("previousSnapshotId", previous.getId().toString());
        out.put("currentSnapshotId", current.getId().toString());
        out.put("gatePass", gateResult.get("pass"));
        out.put("wave", 207);
        out.put("cue", dryRun
                ? "Evaluate dry-run — set dryRun:false to persist alerts"
                : "EU proof grade-drop alerts lite — not PagerDuty SaaS / not SIEM");
        return out;
    }

    @Transactional
    public Map<String, Object> ackAlert(UUID id, Map<String, Object> body, UUID tenantId, String actor) {
        EuLeadershipProofAlertEntity a = alertRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("alert not found"));
        tenantAccessGuard.assertSameTenant(tenantId, a.getTenantId());
        String status = str(body, "status", "ACKED").toUpperCase(Locale.ROOT);
        if (!status.equals("ACKED") && !status.equals("CLOSED") && !status.equals("OPEN")) {
            throw new IllegalArgumentException("status must be OPEN, ACKED, or CLOSED");
        }
        a.setStatus(status);
        a.setAckedAt(status.equals("OPEN") ? null : Instant.now());
        alertRepository.save(a);
        auditService.record("EU_PROOF_ALERT_ACK", actor, "EuLeadershipProofAlert",
                a.getId().toString(), "status=" + status, tenantId);
        Map<String, Object> out = alertView(a);
        out.put("wave", 207);
        out.put("cue", "EU proof grade-drop alerts lite — not PagerDuty SaaS / not SIEM");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> digest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        List<EuLeadershipProofAlertEntity> open = new ArrayList<>();
        for (EuLeadershipProofAlertEntity a : alertsFor(tenantId)) {
            if ("OPEN".equals(a.getStatus() == null ? "OPEN" : a.getStatus())) open.add(a);
        }
        List<Map<String, Object>> alertItems = open.stream().map(EuLeadershipProofService::alertView).toList();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("kind", "eu-leadership-proof-alerts");
        payload.put("wave", 207);
        payload.put("openCount", open.size());
        payload.put("alerts", alertItems);
        payload.put("subject", "EU leadership proof digest — " + open.size() + " open alert(s)");
        payload.put("generatedAt", Instant.now().toString());
        payload.put("tenantId", tenantId == null ? null : tenantId.toString());
        payload.put("cue", "EU proof grade-drop alerts lite — not PagerDuty SaaS / not SIEM");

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
            notify.put("event", "digest.eu-proof");
            notify.put("plannedPayload", payload);
        } else {
            notify = new LinkedHashMap<>(notificationChannelService.fanOut("digest.eu-proof", payload));
            notify.put("dryRun", false);
            notify.put("available", true);
            auditService.record("EU_PROOF_ALERT_DIGEST", actor, "EuLeadershipProofAlert", null,
                    "open=" + open.size() + " sent=" + notify.getOrDefault("sent", 0), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("openCount", open.size());
        out.put("digest", payload);
        out.put("notify", notify);
        out.put("wave", 207);
        out.put("cue", dryRun
                ? "Digest dry-run (default) — set dryRun:false to fan-out digest.eu-proof"
                : "EU proof grade-drop alerts lite — not PagerDuty SaaS / not SIEM");
        return out;
    }

    @Transactional
    public Map<String, Object> syncAlerts(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> evalBody = new LinkedHashMap<>(body == null ? Map.of() : body);
        evalBody.putIfAbsent("forceSeed", true);
        evalBody.put("dryRun", dryRun);
        Map<String, Object> eval = evaluateAlerts(evalBody, tenantId, actor);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "alerts-sync");
        out.put("evaluate", eval);
        out.put("alertsCreated", eval.get("alertsCreated"));
        out.put("wave", 207);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to persist" : OPS_CUE);
        return out;
    }

    // --- helpers ---

    private List<Map<String, Object>> planAlerts(EuLeadershipProofSnapshotEntity previous,
                                                   EuLeadershipProofSnapshotEntity current) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (gradeOrdinal(current.getGrade()) < gradeOrdinal(previous.getGrade())) {
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("alertType", "PROOF_GRADE_DROP");
            a.put("previousGrade", previous.getGrade());
            a.put("currentGrade", current.getGrade());
            a.put("previousScore", previous.getCompositeScorePercent());
            a.put("currentScore", current.getCompositeScorePercent());
            a.put("detail", "Proof grade dropped " + previous.getGrade() + " → " + current.getGrade());
            out.add(a);
        }
        double delta = previous.getCompositeScorePercent() - current.getCompositeScorePercent();
        if (delta >= SCORE_DROP_POINTS) {
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("alertType", "PROOF_SCORE_DROP");
            a.put("previousGrade", previous.getGrade());
            a.put("currentGrade", current.getGrade());
            a.put("previousScore", previous.getCompositeScorePercent());
            a.put("currentScore", current.getCompositeScorePercent());
            a.put("detail", "Proof score dropped " + previous.getCompositeScorePercent()
                    + " → " + current.getCompositeScorePercent()
                    + " (Δ " + round(delta) + " ≥ " + SCORE_DROP_POINTS + ")");
            out.add(a);
        }
        return out;
    }

    private EuLeadershipProofAlertEntity persistAlert(UUID tenantId, Map<String, Object> p) {
        EuLeadershipProofAlertEntity e = new EuLeadershipProofAlertEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setAlertType(String.valueOf(p.get("alertType")));
        e.setPreviousGrade(p.get("previousGrade") == null ? null : String.valueOf(p.get("previousGrade")));
        e.setCurrentGrade(p.get("currentGrade") == null ? null : String.valueOf(p.get("currentGrade")));
        e.setPreviousScore(p.get("previousScore") == null ? null : dbl(p.get("previousScore")));
        e.setCurrentScore(p.get("currentScore") == null ? null : dbl(p.get("currentScore")));
        e.setStatus("OPEN");
        e.setDetail(p.get("detail") == null ? null : String.valueOf(p.get("detail")));
        e.setCreatedAt(Instant.now());
        return alertRepository.save(e);
    }

    private EuLeadershipProofSnapshotEntity persistSnapshot(UUID tenantId, String roleCue,
                                                            Map<String, Object> live, Instant at) {
        EuLeadershipProofSnapshotEntity e = new EuLeadershipProofSnapshotEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setRoleCue(roleCue);
        e.setCompositeScorePercent(dbl(live.get("compositeScorePercent")));
        e.setGrade(String.valueOf(live.get("grade")));
        e.setPathCompletionPercent(dbl(live.get("pathCompletionPercent")));
        e.setArticleCoveragePercent(dbl(live.get("articleCoveragePercent")));
        e.setAirGapFreshnessPercent(dbl(live.get("airGapFreshnessPercent")));
        e.setAirGapFreshnessStatus(live.get("airGapFreshnessStatus") == null
                ? null : String.valueOf(live.get("airGapFreshnessStatus")));
        e.setMsspIsolationPass(Boolean.TRUE.equals(live.get("msspIsolationPass")));
        e.setGapCount(intVal(live.get("gapCount")));
        try {
            e.setDetailJson(MAPPER.writeValueAsString(Map.of(
                    "gaps", live.getOrDefault("gaps", List.of()),
                    "checkedAt", live.get("checkedAt"))));
        } catch (Exception ignored) {
            e.setDetailJson("{}");
        }
        e.setCreatedAt(at);
        return snapshotRepository.save(e);
    }

    private static Map<String, Object> syntheticProof(String grade, double score, double path,
                                                      double articles, String airGap, boolean iso, int gaps) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("grade", grade);
        out.put("compositeScorePercent", score);
        out.put("pathCompletionPercent", path);
        out.put("articleCoveragePercent", articles);
        out.put("airGapFreshnessPercent", "GREEN".equals(airGap) ? 100.0 : 50.0);
        out.put("airGapFreshnessStatus", airGap);
        out.put("msspIsolationPass", iso);
        out.put("gapCount", gaps);
        out.put("gaps", List.of());
        out.put("checkedAt", Instant.now().toString());
        return out;
    }

    private EuLeadershipProofSnapshotEntity resolveSnapshot(UUID tenantId, UUID snapshotId) {
        if (snapshotId != null) {
            EuLeadershipProofSnapshotEntity e = snapshotRepository.findById(snapshotId).orElse(null);
            if (e == null) return null;
            tenantAccessGuard.assertSameTenant(tenantId, e.getTenantId());
            return e;
        }
        List<EuLeadershipProofSnapshotEntity> snaps = snapshotsFor(tenantId);
        return snaps.isEmpty() ? null : snaps.get(0);
    }

    private List<EuLeadershipProofSnapshotEntity> snapshotsFor(UUID tenantId) {
        if (tenantId == null) return snapshotRepository.findAllByOrderByCreatedAtDesc();
        return snapshotRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<EuLeadershipProofAlertEntity> alertsFor(UUID tenantId) {
        if (tenantId == null) return alertRepository.findAllByOrderByCreatedAtDesc();
        return alertRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<EuLeadershipProofCapsuleLinkEntity> capsuleLinksFor(UUID tenantId) {
        if (tenantId == null) return capsuleLinkRepository.findAllByOrderByCreatedAtDesc();
        return capsuleLinkRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<Map<String, Object>> recentAlertRuns(UUID tenantId, int limit) {
        List<EuLeadershipProofAlertSyncRunEntity> runs = tenantId == null
                ? alertSyncRunRepository.findAllByOrderByCreatedAtDesc()
                : alertSyncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuLeadershipProofAlertSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("alertsCreated", r.getAlertsCreated());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            items.add(m);
            if (items.size() >= limit) break;
        }
        return items;
    }

    private List<Map<String, Object>> recentCapsuleRuns(UUID tenantId, int limit) {
        List<EuLeadershipProofCapsuleSyncRunEntity> runs = tenantId == null
                ? capsuleSyncRunRepository.findAllByOrderByCreatedAtDesc()
                : capsuleSyncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuLeadershipProofCapsuleSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("sealed", r.getSealed());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            items.add(m);
            if (items.size() >= limit) break;
        }
        return items;
    }

    private static Map<String, Object> snapshotView(EuLeadershipProofSnapshotEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("tenantId", e.getTenantId() == null ? null : e.getTenantId().toString());
        m.put("roleCue", e.getRoleCue());
        m.put("compositeScorePercent", e.getCompositeScorePercent());
        m.put("grade", e.getGrade());
        m.put("pathCompletionPercent", e.getPathCompletionPercent());
        m.put("articleCoveragePercent", e.getArticleCoveragePercent());
        m.put("airGapFreshnessPercent", e.getAirGapFreshnessPercent());
        m.put("airGapFreshnessStatus", e.getAirGapFreshnessStatus());
        m.put("msspIsolationPass", e.isMsspIsolationPass());
        m.put("gapCount", e.getGapCount());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }

    private static Map<String, Object> alertView(EuLeadershipProofAlertEntity a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.getId().toString());
        m.put("alertType", a.getAlertType());
        m.put("previousGrade", a.getPreviousGrade());
        m.put("currentGrade", a.getCurrentGrade());
        m.put("previousScore", a.getPreviousScore());
        m.put("currentScore", a.getCurrentScore());
        m.put("status", a.getStatus());
        m.put("detail", a.getDetail());
        m.put("createdAt", a.getCreatedAt() == null ? null : a.getCreatedAt().toString());
        m.put("ackedAt", a.getAckedAt() == null ? null : a.getAckedAt().toString());
        return m;
    }

    private static Map<String, Object> capsuleLinkView(EuLeadershipProofCapsuleLinkEntity l) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", l.getId().toString());
        m.put("snapshotId", l.getSnapshotId() == null ? null : l.getSnapshotId().toString());
        m.put("capsuleId", l.getCapsuleId().toString());
        m.put("remoteId", l.getRemoteId());
        m.put("status", l.getStatus());
        m.put("detail", l.getDetail());
        m.put("createdAt", l.getCreatedAt() == null ? null : l.getCreatedAt().toString());
        return m;
    }

    private SignedEvidenceCapsuleService requireCapsuleService() {
        SignedEvidenceCapsuleService svc = capsuleServiceProvider.getIfAvailable();
        if (svc == null) throw new IllegalStateException("SignedEvidenceCapsuleService unavailable");
        return svc;
    }

    private static Map<String, Object> thresholdsFor(String role) {
        return switch (role) {
            case "mssp" -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("role", "mssp");
                m.put("minGrade", "C");
                m.put("minScorePercent", 70);
                m.put("maxArticleGaps", 4);
                m.put("airGapFreshness", "GREEN");
                m.put("minPathCompletionPercent", 83);
                m.put("msspIsolationPass", true);
                m.put("requirePortalCustomers", 1);
                m.put("minBindingsHashed", 1);
                m.put("requireAcceptanceFresh", true);
                m.put("maxAcceptanceAgeHours", 168);
                yield m;
            }
            case "dora-fi" -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("role", "dora-fi");
                m.put("minGrade", "B");
                m.put("minScorePercent", 80);
                m.put("maxArticleGaps", 2);
                m.put("airGapFreshness", "GREEN");
                m.put("minPathCompletionPercent", 100);
                m.put("msspIsolationPass", true);
                m.put("minBindingsHashed", 1);
                m.put("requireAcceptanceFresh", true);
                m.put("maxAcceptanceAgeHours", 168);
                yield m;
            }
            default -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("role", "manufacturer");
                m.put("minGrade", "C");
                m.put("minScorePercent", 70);
                m.put("maxArticleGaps", 3);
                m.put("airGapFreshness", "GREEN");
                m.put("minPathCompletionPercent", 100);
                m.put("msspIsolationPass", true);
                m.put("minBindingsHashed", 1);
                m.put("requireAcceptanceFresh", true);
                m.put("maxAcceptanceAgeHours", 168);
                m.put("requireAirGapReceipt", true);
                yield m;
            }
        };
    }

    private static String normalizeRole(String role) {
        if (role == null || role.isBlank()) return "manufacturer";
        String r = role.trim().toLowerCase(Locale.ROOT);
        if (r.equals("mssp") || r.equals("dora-fi") || r.equals("dora_fi") || r.equals("dorafi")) {
            return r.equals("mssp") ? "mssp" : "dora-fi";
        }
        return "manufacturer";
    }

    private static Map<String, Object> check(String name, Object expected, Object actual, boolean pass) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("expected", expected);
        m.put("actual", actual);
        m.put("pass", pass);
        return m;
    }

    private static int gradeOrdinal(String grade) {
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

    private Map<String, Object> pathBlock(UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        EuGoldenPathService svc = pathProvider.getIfAvailable();
        if (svc == null) {
            out.put("available", false);
            out.put("pathCompletionPercent", 0.0);
            return out;
        }
        Map<String, Object> status = svc.status(tenantId);
        int completed = intVal(status.get("completedSteps"));
        int total = Math.max(1, intVal(status.get("totalSteps")));
        if (total == 0) total = EuGoldenPathService.STEPS.size();
        out.put("available", true);
        out.put("completedSteps", completed);
        out.put("totalSteps", total);
        out.put("pathCompletionPercent", round(100.0 * completed / total));
        out.put("grade", status.get("grade"));
        out.put("scorePercent", status.get("scorePercent"));
        out.put("nextAction", status.get("nextAction"));
        return out;
    }

    /** Wave 232 — latest reference acceptance freshness (7-day stale window). */
    private Map<String, Object> acceptanceBlock(UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        List<EuReferenceAcceptanceRunEntity> runs = tenantId == null
                ? acceptanceRunRepository.findAllByOrderByCreatedAtDesc()
                : acceptanceRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (runs.isEmpty()) {
            out.put("available", false);
            out.put("acceptancePass", false);
            out.put("acceptanceOpen", true);
            out.put("acceptanceAgeHours", -1);
            out.put("acceptanceAt", null);
            return out;
        }
        EuReferenceAcceptanceRunEntity latest = runs.get(0);
        long ageHours = -1;
        if (latest.getCreatedAt() != null) {
            ageHours = Math.max(0, Duration.between(latest.getCreatedAt(), Instant.now()).toHours());
        }
        boolean open = !latest.isPass() || ageHours < 0 || ageHours > 168;
        out.put("available", true);
        out.put("acceptancePass", latest.isPass());
        out.put("acceptanceOpen", open);
        out.put("acceptanceAgeHours", ageHours);
        out.put("acceptanceAt", latest.getCreatedAt() == null ? null : latest.getCreatedAt().toString());
        out.put("roleCue", latest.getRoleCue());
        out.put("runId", latest.getId().toString());
        return out;
    }

    private Map<String, Object> articleBlock(UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        EuArticleTraceabilityService svc = articleProvider.getIfAvailable();
        if (svc == null) {
            out.put("available", false);
            out.put("articleCoveragePercent", 0.0);
            out.put("bindingsHashed", 0);
            return out;
        }
        Map<String, Object> r = svc.readiness(tenantId);
        out.put("available", true);
        out.put("articleCoveragePercent", dbl(r.get("scorePercent")));
        out.put("gapCount", r.get("gapCount"));
        out.put("articlesTotal", r.get("articlesTotal"));
        int hashed = 0;
        try {
            hashed = intVal(svc.summary(tenantId).get("bindingsHashed"));
        } catch (Exception ignored) { }
        out.put("bindingsHashed", hashed);
        return out;
    }

    private Map<String, Object> airGapBlock(UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        AirGapCatalogApplianceService svc = airGapProvider.getIfAvailable();
        if (svc == null) {
            out.put("available", false);
            out.put("freshnessPercent", 0.0);
            out.put("freshnessStatus", "MISSING");
            return out;
        }
        try {
            Map<String, Object> freshness = svc.freshness(tenantId);
            int fresh = intVal(freshness.get("freshCount"));
            int stale = intVal(freshness.get("openStaleCount"));
            int missing = intVal(freshness.get("missingCount"));
            int total = Math.max(1, fresh + stale + missing);
            double pct = round(100.0 * fresh / total);
            String status = stale == 0 && missing == 0 ? "GREEN"
                    : fresh == 0 ? "RED" : "AMBER";
            out.put("available", true);
            out.put("freshCount", fresh);
            out.put("openStaleCount", stale);
            out.put("missingCount", missing);
            out.put("freshnessPercent", pct);
            out.put("freshnessStatus", status);
            return out;
        } catch (Exception e) {
            out.put("available", false);
            out.put("freshnessPercent", 0.0);
            out.put("freshnessStatus", "MISSING");
            out.put("error", e.getMessage());
            return out;
        }
    }

    private Map<String, Object> msspIsolationSelfTest(UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        // Wave 212 — prefer the latest live isolation drill when available.
        MsspPortalService portal = msspPortalProvider.getIfAvailable();
        if (portal != null) {
            try {
                Map<String, Object> latest = portal.latestIsolationDrill(tenantId);
                if (Boolean.TRUE.equals(latest.get("available"))) {
                    out.put("source", "MsspPortalService.isolationDrill");
                    out.put("portalAvailable", true);
                    out.put("pass", Boolean.TRUE.equals(latest.get("pass")));
                    out.put("checksPassed", latest.get("checksPassed"));
                    out.put("checksTotal", latest.get("checksTotal"));
                    out.put("drillId", latest.get("id"));
                    out.put("drillCreatedAt", latest.get("createdAt"));
                    long ageHours = -1;
                    if (latest.get("createdAt") != null) {
                        try {
                            Instant created = Instant.parse(String.valueOf(latest.get("createdAt")));
                            ageHours = Math.max(0, Duration.between(created, Instant.now()).toHours());
                        } catch (Exception ignored) { }
                    }
                    out.put("drillAgeHours", ageHours);
                    out.put("scopedTenant", tenantId == null ? null : tenantId.toString());
                    return out;
                }
            } catch (Exception ignored) { }
        }
        out.put("source", "TenantAccessGuard");
        try {
            UUID a = UUID.fromString("a1000001-0000-4000-8000-000000000001");
            UUID b = UUID.fromString("b1000001-0000-4000-8000-000000000001");
            boolean crossDenied = false;
            try {
                tenantAccessGuard.assertSameTenant(a, b);
            } catch (SecurityException se) {
                crossDenied = true;
            }
            boolean sameOk = true;
            try {
                tenantAccessGuard.assertSameTenant(a, a);
            } catch (SecurityException se) {
                sameOk = false;
            }
            out.put("portalAvailable", portal != null);
            out.put("crossTenantDenied", crossDenied);
            out.put("sameTenantAllowed", sameOk);
            out.put("pass", crossDenied && sameOk);
            out.put("scopedTenant", tenantId == null ? null : tenantId.toString());
        } catch (Exception e) {
            out.put("pass", false);
            out.put("error", e.getMessage());
        }
        return out;
    }

    /**
     * Wave 213 — reference deployment acceptance: gate + path + hashed bindings + air-gap + isolation.
     */
    @Transactional
    public Map<String, Object> referenceAcceptance(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean runDrill = flag(body, "runIsolationDrill", true);
        String role = str(body, "role", "manufacturer");

        if (runDrill) {
            MsspPortalService portal = msspPortalProvider.getIfAvailable();
            if (portal != null) {
                portal.isolationDrill(Map.of("dryRun", false), tenantId, actor);
            }
        }

        Map<String, Object> live = proof(tenantId);
        Map<String, Object> gateResult = gate(tenantId, role, true);
        Map<String, Object> articles = articleBlock(tenantId);
        EuArticleTraceabilityService articleSvc = articleProvider.getIfAvailable();
        int hashed = 0;
        if (articleSvc != null) {
            hashed = intVal(articleSvc.summary(tenantId).get("bindingsHashed"));
        }

        boolean gatePass = Boolean.TRUE.equals(gateResult.get("pass"));
        double pathPct = dbl(live.get("pathCompletionPercent"));
        String airGapStatus = String.valueOf(live.get("airGapFreshnessStatus"));
        boolean isolationPass = Boolean.TRUE.equals(live.get("msspIsolationPass"));
        boolean hashedOk = hashed > 0;
        double minPath = 100.0;
        if (gateResult.get("thresholds") instanceof Map<?, ?> th && th.get("minPathCompletionPercent") != null) {
            minPath = dbl(th.get("minPathCompletionPercent"));
        }
        boolean pathOk = pathPct + 1e-9 >= minPath;

        List<String> failures = new ArrayList<>();
        if (!gatePass) failures.add("threshold gate failed");
        if (!pathOk) failures.add("path completion below role minimum");
        if (!hashedOk) failures.add("no content-hashed article bindings — sync articles (Wave 209)");
        if (!"GREEN".equals(airGapStatus)) failures.add("air-gap freshness not GREEN");
        if (!isolationPass) failures.add("MSSP isolation drill/self-test failed");
        boolean pass = failures.isEmpty();

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("gate", Map.of("pass", gatePass, "failureCount", gateResult.get("failureCount")));
        detail.put("pathCompletionPercent", pathPct);
        detail.put("bindingsHashed", hashed);
        detail.put("airGapFreshnessStatus", airGapStatus);
        detail.put("msspIsolationPass", isolationPass);
        detail.put("articleCoveragePercent", articles.get("articleCoveragePercent"));
        detail.put("failures", failures);

        if (!dryRun) {
            EuReferenceAcceptanceRunEntity run = new EuReferenceAcceptanceRunEntity();
            run.setId(UUID.randomUUID());
            run.setTenantId(tenantId);
            run.setRoleCue(normalizeRole(role));
            run.setPass(pass);
            run.setGatePass(gatePass);
            run.setPathCompletionPercent(pathPct);
            run.setHashedBindings(hashed);
            run.setAirGapFreshnessStatus(airGapStatus);
            run.setIsolationPass(isolationPass);
            try {
                run.setDetailJson(MAPPER.writeValueAsString(detail));
            } catch (Exception e) {
                run.setDetailJson("{}");
            }
            run.setActor(actor);
            run.setCreatedAt(Instant.now());
            acceptanceRunRepository.save(run);
            auditService.record("EU_REFERENCE_ACCEPTANCE", actor, "EuReferenceAcceptanceRun",
                    run.getId().toString(), "pass=" + pass + " role=" + normalizeRole(role), tenantId);
            detail.put("runId", run.getId().toString());
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("role", normalizeRole(role));
        out.put("pass", pass);
        out.put("failures", failures);
        out.put("failureCount", failures.size());
        out.put("gatePass", gatePass);
        out.put("pathCompletionPercent", pathPct);
        out.put("bindingsHashed", hashed);
        out.put("airGapFreshnessStatus", airGapStatus);
        out.put("msspIsolationPass", isolationPass);
        out.put("compositeScorePercent", live.get("compositeScorePercent"));
        out.put("grade", live.get("grade"));
        out.put("detail", detail);
        out.put("wave", 213);
        out.put("cue", dryRun
                ? "Reference acceptance dry-run — set dryRun:false to persist"
                : "EU reference acceptance lite — mirrors samples/reference + proof gate; not a certification");
        return out;
    }

    /**
     * Wave 220 — one-click evaluator share pack: acceptance + anonymized export + counsel excerpt.
     * Wave 260 — {@code skipAcceptance:true} reuses a precomputed acceptance map (week-ops close).
     */
    @Transactional
    public Map<String, Object> evaluatorShare(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        String role = str(body, "role", "manufacturer");
        boolean skipAcceptance = flag(body, "skipAcceptance", false);

        Map<String, Object> acceptance;
        if (skipAcceptance && body != null && body.get("acceptance") instanceof Map<?, ?> pre) {
            @SuppressWarnings("unchecked")
            Map<String, Object> reused = new LinkedHashMap<>((Map<String, Object>) pre);
            acceptance = reused;
        } else {
            acceptance = referenceAcceptance(Map.of(
                    "dryRun", dryRun,
                    "role", role,
                    "runIsolationDrill", flag(body, "runIsolationDrill", false)), tenantId, actor);
        }

        Map<String, Object> export = Map.of("available", false);
        EuGoldenPathService path = pathProvider.getIfAvailable();
        if (path != null) {
            try {
                export = path.referenceExport(tenantId);
            } catch (Exception e) {
                export = Map.of("available", false, "error", String.valueOf(e.getMessage()));
            }
        }

        Map<String, Object> counselExcerpt = new LinkedHashMap<>();
        EuCounselPackService counsel = counselProvider.getIfAvailable();
        if (counsel != null) {
            try {
                Map<String, Object> pack = counsel.pack(tenantId);
                counselExcerpt.put("available", true);
                counselExcerpt.put("version", pack.get("version"));
                counselExcerpt.put("articleCount", pack.get("articleCount"));
                counselExcerpt.put("disclaimer", pack.get("disclaimer"));
                Object articles = pack.get("articles");
                if (articles instanceof List<?> list) {
                    List<Map<String, Object>> excerpt = new ArrayList<>();
                    for (Object o : list) {
                        if (!(o instanceof Map<?, ?> m)) continue;
                        Map<String, Object> row = new LinkedHashMap<>();
                        row.put("code", m.get("code"));
                        row.put("framework", m.get("framework"));
                        Object content = m.get("content");
                        if (content != null) {
                            String text = String.valueOf(content);
                            row.put("excerpt", text.length() > 280 ? text.substring(0, 277) + "..." : text);
                        }
                        if (m.get("liveEvidenceStatus") != null) {
                            row.put("liveEvidenceStatus", m.get("liveEvidenceStatus"));
                        }
                        excerpt.add(row);
                        if (excerpt.size() >= 5) break;
                    }
                    counselExcerpt.put("articles", excerpt);
                }
                counselExcerpt.put("cue", "Counsel excerpt only — not legal advice");
            } catch (Exception e) {
                counselExcerpt.put("available", false);
                counselExcerpt.put("error", String.valueOf(e.getMessage()));
            }
        } else {
            counselExcerpt.put("available", false);
        }

        // Wave 236/246 — QES return + dual-host transfer receipt excerpts
        Map<String, Object> qesReturn = qesReturnExcerpt(tenantId);
        Map<String, Object> airGapReceipt = airGapReceiptExcerpt(tenantId);

        boolean acceptancePass = Boolean.TRUE.equals(acceptance.get("pass"));
        boolean exportOk = export.containsKey("format")
                || "EU_REFERENCE_EVALUATOR_BUNDLE".equals(String.valueOf(export.get("format")));
        if (export.containsKey("format")) {
            exportOk = true;
        } else if (Boolean.FALSE.equals(export.get("available"))) {
            exportOk = false;
        }
        boolean counselOk = Boolean.TRUE.equals(counselExcerpt.get("available"));
        boolean pass = acceptancePass && exportOk;

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("acceptancePass", acceptancePass);
        detail.put("exportOk", exportOk);
        detail.put("counselOk", counselOk);
        detail.put("qesHashMatch", qesReturn.get("hashMatch"));
        detail.put("airGapReceiptAvailable", airGapReceipt.get("available"));
        detail.put("role", normalizeRole(role));
        // Wave 267 — audit whether acceptance was reused from week-ops close
        if (skipAcceptance) {
            detail.put("skipAcceptance", true);
        }

        if (!dryRun) {
            EuEvaluatorShareRunEntity run = new EuEvaluatorShareRunEntity();
            run.setId(UUID.randomUUID());
            run.setTenantId(tenantId);
            run.setRoleCue(normalizeRole(role));
            run.setPass(pass);
            run.setAcceptancePass(acceptancePass);
            try {
                run.setDetailJson(MAPPER.writeValueAsString(detail));
            } catch (Exception e) {
                run.setDetailJson("{}");
            }
            run.setActor(actor);
            run.setCreatedAt(Instant.now());
            evaluatorShareRunRepository.save(run);
            auditService.record("EU_EVALUATOR_SHARE", actor, "EuEvaluatorShareRun",
                    run.getId().toString(),
                    "pass=" + pass + " role=" + normalizeRole(role)
                            + (skipAcceptance ? " skipAcceptance=true" : ""),
                    tenantId);
            detail.put("runId", run.getId().toString());
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("role", normalizeRole(role));
        out.put("pass", pass);
        out.put("acceptancePass", acceptancePass);
        out.put("skipAcceptance", skipAcceptance);
        out.put("acceptance", acceptance);
        out.put("export", export);
        out.put("counselExcerpt", counselExcerpt);
        out.put("qesReturn", qesReturn);
        out.put("airGapReceipt", airGapReceipt);
        out.put("detail", detail);
        out.put("wave", SHARE_WAVE);
        out.put("cue", dryRun
                ? "Evaluator share dry-run — set dryRun:false to persist"
                : "EU evaluator share pack lite — acceptance + export + counsel + QES/receipt cues; not a certification");
        return out;
    }

    /** Wave 227 — evaluator share run history. */
    @Transactional(readOnly = true)
    public Map<String, Object> evaluatorShares(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<EuEvaluatorShareRunEntity> runs = tenantId == null
                ? evaluatorShareRunRepository.findAllByOrderByCreatedAtDesc()
                : evaluatorShareRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuEvaluatorShareRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("roleCue", r.getRoleCue());
            m.put("pass", r.isPass());
            m.put("acceptancePass", r.isAcceptancePass());
            m.put("actor", r.getActor());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            // Wave 248 — age / stale cue (7-day window, mirrors week-ops)
            long ageHours = -1;
            if (r.getCreatedAt() != null) {
                ageHours = Math.max(0, Duration.between(r.getCreatedAt(), Instant.now()).toHours());
            }
            boolean shareOpen = !r.isPass() || ageHours < 0 || ageHours > 168;
            m.put("ageHours", ageHours);
            m.put("shareOpen", shareOpen);
            // Wave 238 — surface detail_json QES/receipt/counsel cues
            Map<String, Object> detail = parseDetailJson(r.getDetailJson());
            if (detail.get("qesHashMatch") != null) m.put("qesHashMatch", detail.get("qesHashMatch"));
            if (detail.get("airGapReceiptAvailable") != null) {
                m.put("airGapReceiptAvailable", detail.get("airGapReceiptAvailable"));
            }
            if (detail.get("counselOk") != null) m.put("counselOk", detail.get("counselOk"));
            if (detail.get("exportOk") != null) m.put("exportOk", detail.get("exportOk"));
            if (detail.get("qesAvailable") != null) m.put("qesAvailable", detail.get("qesAvailable"));
            if (Boolean.TRUE.equals(detail.get("skipAcceptance"))) {
                m.put("skipAcceptance", true);
            }
            items.add(m);
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", SHARE_WAVE);
        out.put("cue", "Evaluator share history lite — not a case-study CMS");
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parseDetailJson(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            Object parsed = MAPPER.readValue(json, Map.class);
            if (parsed instanceof Map<?, ?> m) return (Map<String, Object>) m;
        } catch (Exception ignored) { }
        return Map.of();
    }

    /** Wave 276 — latest evaluator share that reused acceptance (week-ops close). */
    private Map<String, Object> lastCloseShareBlock(UUID tenantId) {
        List<EuEvaluatorShareRunEntity> runs = tenantId == null
                ? evaluatorShareRunRepository.findAllByOrderByCreatedAtDesc()
                : evaluatorShareRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        for (EuEvaluatorShareRunEntity r : runs) {
            Map<String, Object> detail = parseDetailJson(r.getDetailJson());
            if (!Boolean.TRUE.equals(detail.get("skipAcceptance"))) continue;
            long ageHours = -1;
            if (r.getCreatedAt() != null) {
                ageHours = Math.max(0, Duration.between(r.getCreatedAt(), Instant.now()).toHours());
            }
            boolean shareOpen = !r.isPass() || ageHours < 0 || ageHours > 168;
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("available", true);
            out.put("skipAcceptance", true);
            out.put("pass", r.isPass());
            out.put("acceptancePass", r.isAcceptancePass());
            out.put("roleCue", r.getRoleCue());
            out.put("ageHours", ageHours);
            out.put("shareOpen", shareOpen);
            out.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.put("shareId", r.getId().toString());
            return out;
        }
        Map<String, Object> empty = new LinkedHashMap<>();
        empty.put("available", false);
        empty.put("skipAcceptance", false);
        empty.put("cue", "No week-ops close share yet — POST /path/week-ops-close");
        return empty;
    }

    /** Wave 246 — shared QES return excerpt for proof board + evaluator share. */
    private Map<String, Object> qesReturnExcerpt(UUID tenantId) {
        Map<String, Object> qesReturn = new LinkedHashMap<>();
        EuQesHandoffService qes = qesProvider.getIfAvailable();
        if (qes != null) {
            try {
                Map<String, Object> listed = qes.list(tenantId, 1);
                Object items = listed.get("items");
                if (items instanceof List<?> l && !l.isEmpty() && l.get(0) instanceof Map<?, ?> row) {
                    qesReturn.put("available", true);
                    qesReturn.put("id", row.get("id"));
                    qesReturn.put("status", row.get("status"));
                    qesReturn.put("hashMatch", row.get("hashMatch"));
                    qesReturn.put("returnedHash", row.get("returnedHash"));
                    qesReturn.put("capsuleHash", row.get("capsuleHash"));
                    qesReturn.put("docCue", row.get("docCue"));
                } else {
                    qesReturn.put("available", false);
                    qesReturn.put("cue", "No QES handoff packs — POST /qes-handoff/prepare");
                }
            } catch (Exception e) {
                qesReturn.put("available", false);
                qesReturn.put("error", String.valueOf(e.getMessage()));
            }
        } else {
            qesReturn.put("available", false);
        }
        return qesReturn;
    }

    /** Wave 246 — shared air-gap transfer receipt excerpt. */
    private Map<String, Object> airGapReceiptExcerpt(UUID tenantId) {
        Map<String, Object> airGapReceipt = new LinkedHashMap<>();
        AirGapTrustRootService trust = airGapTrustProvider.getIfAvailable();
        if (trust != null) {
            try {
                Map<String, Object> receipts = trust.receipts(tenantId, 1);
                Object items = receipts.get("items");
                if (items instanceof List<?> l && !l.isEmpty() && l.get(0) instanceof Map<?, ?> row) {
                    airGapReceipt.put("available", true);
                    airGapReceipt.put("manifestHash", row.get("manifestHash"));
                    airGapReceipt.put("keyId", row.get("keyId"));
                    airGapReceipt.put("status", row.get("status"));
                    airGapReceipt.put("createdAt", row.get("createdAt"));
                } else {
                    airGapReceipt.put("available", false);
                    airGapReceipt.put("cue", "No transfer receipts — POST /airgap/transfer-receipts");
                }
            } catch (Exception e) {
                airGapReceipt.put("available", false);
                airGapReceipt.put("error", String.valueOf(e.getMessage()));
            }
        } else {
            airGapReceipt.put("available", false);
        }
        return airGapReceipt;
    }

    private static boolean flag(Map<String, Object> body, String key, boolean defaultValue) {
        if (body == null || body.get(key) == null) return defaultValue;
        return Boolean.parseBoolean(String.valueOf(body.get(key)));
    }

    private static String str(Map<String, Object> body, String key, String defaultValue) {
        if (body == null || body.get(key) == null) return defaultValue;
        String v = String.valueOf(body.get(key)).trim();
        return v.isEmpty() ? defaultValue : v;
    }

    private static UUID parseUuid(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        try {
            return UUID.fromString(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return null;
        }
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try { return Integer.parseInt(String.valueOf(v)); }
        catch (NumberFormatException e) { return 0; }
    }

    private static double dbl(Object v) {
        if (v instanceof Number n) return n.doubleValue();
        if (v == null) return 0.0;
        try { return Double.parseDouble(String.valueOf(v)); }
        catch (NumberFormatException e) { return 0.0; }
    }

    private static double round(double v) {
        return Math.round(v * 10.0) / 10.0;
    }

    private static String gradeFor(double score) {
        if (score >= 90.0) return "A";
        if (score >= 80.0) return "B";
        if (score >= 70.0) return "C";
        if (score >= 60.0) return "D";
        return "F";
    }
}
