package com.vulnscan.engine.mssp;

import com.vulnscan.core.entity.MsspEuScorecardCapsuleLinkEntity;
import com.vulnscan.core.entity.MsspEuScorecardCapsuleSyncRunEntity;
import com.vulnscan.core.entity.MsspEuScorecardEntity;
import com.vulnscan.core.repository.MsspEuScorecardCapsuleLinkRepository;
import com.vulnscan.core.repository.MsspEuScorecardCapsuleSyncRunRepository;
import com.vulnscan.core.repository.MsspEuScorecardRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.SignedEvidenceCapsuleService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 173 — MSSP EU scorecard → evidence capsule seal bridge lite.
 * Seals Wave 154 READY scorecards into Wave 137 evidence capsules.
 * Not MSSP portal SaaS / not eIDAS.
 */
@Service
public class MsspEuScorecardCapsuleBridgeService {

    public static final String CUE =
            "MSSP EU scorecard-capsule seal bridge lite — not MSSP portal SaaS / not eIDAS";

    private static final Set<String> SEALABLE = Set.of("READY");

    private final MsspEuScorecardCapsuleLinkRepository linkRepository;
    private final MsspEuScorecardCapsuleSyncRunRepository syncRunRepository;
    private final MsspEuScorecardRepository scorecardRepository;
    private final AuditService auditService;
    private final ObjectProvider<MsspEuScorecardService> scorecardServiceProvider;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider;

    public MsspEuScorecardCapsuleBridgeService(MsspEuScorecardCapsuleLinkRepository linkRepository,
                                                 MsspEuScorecardCapsuleSyncRunRepository syncRunRepository,
                                                 MsspEuScorecardRepository scorecardRepository,
                                                 AuditService auditService,
                                                 ObjectProvider<MsspEuScorecardService> scorecardServiceProvider,
                                                 ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider) {
        this.linkRepository = linkRepository;
        this.syncRunRepository = syncRunRepository;
        this.scorecardRepository = scorecardRepository;
        this.auditService = auditService;
        this.scorecardServiceProvider = scorecardServiceProvider;
        this.capsuleServiceProvider = capsuleServiceProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String status, int limit) {
        return listLinks(tenantId, status, limit);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listLinks(UUID tenantId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (MsspEuScorecardCapsuleLinkEntity link : linksFor(tenantId)) {
            if (st != null && !st.equals(link.getStatus())) continue;
            items.add(linkView(link));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 173);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<MsspEuScorecardCapsuleLinkEntity> all = linksFor(tenantId);
        int linked = 0, failed = 0;
        for (MsspEuScorecardCapsuleLinkEntity l : all) {
            if ("FAILED".equals(l.getStatus())) failed++;
            else linked++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("linked", linked);
        out.put("failed", failed);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 173);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        SignedEvidenceCapsuleService capsuleService = capsuleServiceProvider.getIfAvailable();
        MsspEuScorecardService scorecardService = scorecardServiceProvider.getIfAvailable();

        Map<String, Object> capsuleReady = capsuleService != null
                ? capsuleService.readiness(tenantId) : Map.of("keysActive", false);
        Map<String, Object> scorecardReady = scorecardService != null
                ? scorecardService.summary(tenantId) : Map.of("scorecardsReady", 0);

        List<String> gaps = new ArrayList<>();
        if (!Boolean.TRUE.equals(capsuleReady.get("keysActive"))) {
            gaps.add("Ensure evidence signing key before sealing");
        }
        if (intVal(scorecardReady.get("scorecardsReady")) == 0) {
            gaps.add("No READY MSSP EU scorecards — run sync/generate first");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("keysActive", capsuleReady.get("keysActive"));
        out.put("scorecardsReady", scorecardReady.get("scorecardsReady"));
        out.put("scorecardsDraft", scorecardReady.get("scorecardsDraft"));
        out.put("linkCount", linksFor(tenantId).size());
        out.put("canSeal", capsuleService != null && scorecardService != null);
        out.put("gaps", gaps);
        out.put("wave", 173);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> seal(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        UUID scorecardId = parseUuid(body, "scorecardId");

        MsspEuScorecardEntity scorecard = resolveScorecard(tenantId, scorecardId);
        if (scorecard == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("sealed", false);
            out.put("reason", "no READY MSSP EU scorecard found — run sync/generate first");
            out.put("dryRun", dryRun);
            out.put("cue", CUE);
            return out;
        }

        SignedEvidenceCapsuleService capsuleService = requireCapsuleService();
        capsuleService.ensureKey(tenantId, actor);

        Map<String, Object> sealBody = new LinkedHashMap<>();
        sealBody.put("capsuleType", "MSSP_EU_SCORECARD");
        sealBody.put("dryRun", dryRun);
        sealBody.put("sourceId", scorecard.getId().toString());
        sealBody.put("payload", buildScorecardPayload(scorecard));

        Map<String, Object> sealResult = capsuleService.seal(sealBody, tenantId, actor);

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>(sealResult);
            out.put("scorecardId", scorecard.getId().toString());
            out.put("customerRemoteId", scorecard.getCustomerRemoteId());
            out.put("wouldLink", true);
            out.put("cue", CUE);
            return out;
        }

        UUID capsuleId = parseUuid(sealResult, "id");
        if (capsuleId == null) {
            throw new IllegalStateException("seal did not return capsule id");
        }

        MsspEuScorecardCapsuleLinkEntity link = persistLink(tenantId, scorecard.getId(), capsuleId,
                String.valueOf(sealResult.get("remoteId")),
                "LINKED", linkDetail(scorecard));

        auditService.record("MSSP_EU_SCORECARD_CAPSULE_SEAL", actor, "MsspEuScorecardCapsuleLink",
                link.getId().toString(), "scorecard=" + scorecard.getId() + " capsule=" + capsuleId, tenantId);

        Map<String, Object> out = new LinkedHashMap<>(sealResult);
        out.put("sealed", true);
        out.put("scorecardId", scorecard.getId().toString());
        out.put("customerRemoteId", scorecard.getCustomerRemoteId());
        out.put("link", linkView(link));
        out.put("cue", CUE);
        return out;
    }

    /** Wave 200 portal prep alias — sync/generate+seal with forceSeed default true. */
    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        Map<String, Object> syncResult = sync(
                Map.of("forceSeed", forceSeed, "dryRun", dryRun), tenantId, actor);
        Map<String, Object> out = new LinkedHashMap<>(syncResult);
        out.put("pullMapped", true);
        out.put("cue", dryRun
                ? "Would forceSeed scorecards + seal capsule + link"
                : "MSSP EU scorecard capsule pull-mapped complete (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        MsspEuScorecardService scorecardService = scorecardServiceProvider.getIfAvailable();

        int scorecardsEnsured = 0;
        if (forceSeed && !dryRun && scorecardService != null) {
            Map<String, Object> gen = scorecardService.generate(Map.of("dryRun", false), tenantId, actor);
            scorecardsEnsured = intVal(gen.get("generated"));
        }

        Map<String, Object> sealResult = Map.of("skipped", true);
        MsspEuScorecardCapsuleLinkEntity link = null;
        int sealed = 0;
        if (!dryRun) {
            requireCapsuleService().ensureKey(tenantId, actor);
            // Seal every READY scorecard so MSSP portal customers each get a live link.
            for (MsspEuScorecardEntity sc : scorecardsFor(tenantId)) {
                if (!isSealable(sc)) continue;
                if (alreadyLinked(sc.getId())) continue;
                Map<String, Object> one = seal(Map.of("dryRun", false, "scorecardId", sc.getId().toString()),
                        tenantId, actor);
                if (Boolean.TRUE.equals(one.get("sealed"))) {
                    sealed++;
                    sealResult = one;
                    if (one.get("link") instanceof Map<?, ?> lv && lv.get("id") != null) {
                        link = linkRepository.findById(UUID.fromString(String.valueOf(lv.get("id")))).orElse(null);
                    }
                }
            }
            if (sealed == 0) {
                sealResult = seal(Map.of("dryRun", false), tenantId, actor);
                sealed = Boolean.TRUE.equals(sealResult.get("sealed")) ? 1 : 0;
                if (sealResult.get("link") instanceof Map<?, ?> lv && lv.get("id") != null) {
                    link = linkRepository.findById(UUID.fromString(String.valueOf(lv.get("id")))).orElse(null);
                }
            }
        }

        if (!dryRun) {
            recordRun(tenantId, forceSeed ? "bridge-forceSeed" : "bridge-sync", false,
                    sealed, sealed,
                    "scorecards=" + scorecardsEnsured + " sealed=" + sealed, actor);
            auditService.record("MSSP_EU_SCORECARD_CAPSULE_SYNC", actor, "MsspEuScorecardCapsuleSyncRun", null,
                    "scorecards=" + scorecardsEnsured + " sealed=" + sealed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", forceSeed ? "bridge-forceSeed" : "bridge-sync");
        out.put("scorecardsEnsured", scorecardsEnsured);
        out.put("sealed", sealed);
        out.put("seal", sealResult);
        if (link != null) out.put("link", linkView(link));
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to generate scorecard + seal + link" : CUE);
        return out;
    }

    private boolean alreadyLinked(UUID scorecardId) {
        for (MsspEuScorecardCapsuleLinkEntity l : linkRepository.findAllByOrderByCreatedAtDesc()) {
            if (scorecardId.equals(l.getScorecardId()) && "LINKED".equals(l.getStatus())) return true;
        }
        return false;
    }

    private MsspEuScorecardEntity resolveScorecard(UUID tenantId, UUID scorecardId) {
        if (scorecardId != null) {
            return scorecardRepository.findById(scorecardId)
                    .filter(s -> tenantId == null || tenantId.equals(s.getTenantId()))
                    .filter(this::isSealable)
                    .orElse(null);
        }
        for (MsspEuScorecardEntity s : scorecardsFor(tenantId)) {
            if (isSealable(s)) return s;
        }
        return null;
    }

    private List<MsspEuScorecardEntity> scorecardsFor(UUID tenantId) {
        return tenantId == null
                ? scorecardRepository.findAllByOrderByGeneratedAtDescCreatedAtDesc()
                : scorecardRepository.findByTenantIdOrderByGeneratedAtDescCreatedAtDesc(tenantId);
    }

    private boolean isSealable(MsspEuScorecardEntity s) {
        return s.getStatus() != null && SEALABLE.contains(s.getStatus().toUpperCase(Locale.ROOT));
    }

    private Map<String, Object> buildScorecardPayload(MsspEuScorecardEntity scorecard) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "EVIDENCE_CAPSULE_MSSP_EU_SCORECARD");
        out.put("wave", 173);
        out.put("scorecardId", scorecard.getId().toString());
        out.put("customerId", scorecard.getCustomerId().toString());
        out.put("customerRemoteId", scorecard.getCustomerRemoteId());
        out.put("scorePercent", scorecard.getScorePercent());
        out.put("grade", scorecard.getGrade());
        out.put("status", scorecard.getStatus());
        out.put("source", scorecard.getSource());
        out.put("generatedAt", scorecard.getGeneratedAt() == null ? null : scorecard.getGeneratedAt().toString());
        out.put("sealedAt", Instant.now().toString());
        out.put("cue", CUE);
        return out;
    }

    private MsspEuScorecardCapsuleLinkEntity persistLink(UUID tenantId, UUID scorecardId, UUID capsuleId,
                                                          String remoteId, String status, String detail) {
        MsspEuScorecardCapsuleLinkEntity link = new MsspEuScorecardCapsuleLinkEntity();
        link.setId(UUID.randomUUID());
        link.setTenantId(tenantId);
        link.setScorecardId(scorecardId);
        link.setCapsuleId(capsuleId);
        link.setRemoteId(remoteId);
        link.setStatus(status);
        link.setDetail(detail);
        link.setCreatedAt(Instant.now());
        return linkRepository.save(link);
    }

    private static String linkDetail(MsspEuScorecardEntity scorecard) {
        return "customer=" + scorecard.getCustomerRemoteId()
                + " grade=" + scorecard.getGrade()
                + " status=" + scorecard.getStatus();
    }

    private List<MsspEuScorecardCapsuleLinkEntity> linksFor(UUID tenantId) {
        return tenantId == null
                ? linkRepository.findAllByOrderByCreatedAtDesc()
                : linkRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int linksCreated, int sealed,
                           String detail, String actor) {
        MsspEuScorecardCapsuleSyncRunEntity run = new MsspEuScorecardCapsuleSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setLinksCreated(linksCreated);
        run.setSealed(sealed);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<MsspEuScorecardCapsuleSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (MsspEuScorecardCapsuleSyncRunEntity r : runs) {
            out.add(runView(r));
            if (out.size() >= limit) break;
        }
        return out;
    }

    private SignedEvidenceCapsuleService requireCapsuleService() {
        SignedEvidenceCapsuleService svc = capsuleServiceProvider.getIfAvailable();
        if (svc == null) {
            throw new IllegalStateException("SignedEvidenceCapsuleService unavailable");
        }
        return svc;
    }

    private static Map<String, Object> linkView(MsspEuScorecardCapsuleLinkEntity l) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", l.getId().toString());
        m.put("tenantId", l.getTenantId() == null ? null : l.getTenantId().toString());
        m.put("scorecardId", l.getScorecardId().toString());
        m.put("capsuleId", l.getCapsuleId().toString());
        m.put("remoteId", l.getRemoteId());
        m.put("status", l.getStatus());
        m.put("detail", l.getDetail());
        m.put("createdAt", l.getCreatedAt() == null ? null : l.getCreatedAt().toString());
        return m;
    }

    private static Map<String, Object> runView(MsspEuScorecardCapsuleSyncRunEntity r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId().toString());
        m.put("mode", r.getMode());
        m.put("dryRun", r.isDryRun());
        m.put("linksCreated", r.getLinksCreated());
        m.put("sealed", r.getSealed());
        m.put("detail", r.getDetail());
        m.put("actor", r.getActor());
        m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
        return m;
    }

    private static UUID parseUuid(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        if (s.isBlank()) return null;
        return UUID.fromString(s);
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
