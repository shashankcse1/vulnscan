package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.EuAuditorBundleEntity;
import com.vulnscan.core.entity.EuBundleCapsuleLinkEntity;
import com.vulnscan.core.entity.EuBundleCapsuleSyncRunEntity;
import com.vulnscan.core.repository.EuAuditorBundleRepository;
import com.vulnscan.core.repository.EuBundleCapsuleLinkRepository;
import com.vulnscan.core.repository.EuBundleCapsuleSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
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
 * Wave 167 — EU auditor bundle → evidence capsule seal bridge lite.
 * Seals Wave 164 READY bundles into Wave 137 evidence capsules.
 * Not eIDAS / not SOAR / not Stella Ops.
 */
@Service
public class EuBundleCapsuleBridgeService {

    public static final String CUE =
            "EU auditor bundle-capsule seal bridge lite — not eIDAS / not SOAR / not Stella Ops";

    private static final Set<String> SEALABLE = Set.of("READY", "EXPORTED");

    private final EuBundleCapsuleLinkRepository linkRepository;
    private final EuBundleCapsuleSyncRunRepository syncRunRepository;
    private final EuAuditorBundleRepository bundleRepository;
    private final AuditService auditService;
    private final ObjectProvider<EuAuditorBundleService> bundleServiceProvider;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider;

    public EuBundleCapsuleBridgeService(EuBundleCapsuleLinkRepository linkRepository,
                                          EuBundleCapsuleSyncRunRepository syncRunRepository,
                                          EuAuditorBundleRepository bundleRepository,
                                          AuditService auditService,
                                          ObjectProvider<EuAuditorBundleService> bundleServiceProvider,
                                          ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider) {
        this.linkRepository = linkRepository;
        this.syncRunRepository = syncRunRepository;
        this.bundleRepository = bundleRepository;
        this.auditService = auditService;
        this.bundleServiceProvider = bundleServiceProvider;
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
        for (EuBundleCapsuleLinkEntity link : linksFor(tenantId)) {
            if (st != null && !st.equals(link.getStatus())) continue;
            items.add(linkView(link));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 167);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuBundleCapsuleLinkEntity> all = linksFor(tenantId);
        int linked = 0, failed = 0;
        for (EuBundleCapsuleLinkEntity l : all) {
            if ("FAILED".equals(l.getStatus())) failed++;
            else linked++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("linked", linked);
        out.put("failed", failed);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 167);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        SignedEvidenceCapsuleService capsuleService = capsuleServiceProvider.getIfAvailable();
        EuAuditorBundleService bundleService = bundleServiceProvider.getIfAvailable();

        Map<String, Object> capsuleReady = capsuleService != null
                ? capsuleService.readiness(tenantId) : Map.of("keysActive", false);
        Map<String, Object> bundleReady = bundleService != null
                ? bundleService.summary(tenantId) : Map.of("ready", 0);

        List<String> gaps = new ArrayList<>();
        if (!Boolean.TRUE.equals(capsuleReady.get("keysActive"))) {
            gaps.add("Ensure evidence signing key before sealing");
        }
        if (intVal(bundleReady.get("ready")) == 0 && intVal(bundleReady.get("exported")) == 0) {
            gaps.add("No READY/EXPORTED auditor bundles — run generate/sync first");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("keysActive", capsuleReady.get("keysActive"));
        out.put("bundlesReady", bundleReady.get("ready"));
        out.put("bundlesExported", bundleReady.get("exported"));
        out.put("linkCount", linksFor(tenantId).size());
        out.put("canSeal", capsuleService != null && bundleService != null);
        out.put("gaps", gaps);
        out.put("wave", 167);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> seal(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        UUID bundleId = parseUuid(body, "bundleId");

        EuAuditorBundleEntity bundle = resolveBundle(tenantId, bundleId);
        if (bundle == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("sealed", false);
            out.put("reason", "no READY/EXPORTED auditor bundle found — run generate/sync first");
            out.put("dryRun", dryRun);
            out.put("cue", CUE);
            return out;
        }

        SignedEvidenceCapsuleService capsuleService = requireCapsuleService();
        capsuleService.ensureKey(tenantId, actor);

        Map<String, Object> sealBody = new LinkedHashMap<>();
        sealBody.put("capsuleType", "EU_AUDITOR_BUNDLE");
        sealBody.put("dryRun", dryRun);
        sealBody.put("sourceId", bundle.getId().toString());
        sealBody.put("payload", buildBundlePayload(bundle));

        Map<String, Object> sealResult = capsuleService.seal(sealBody, tenantId, actor);

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>(sealResult);
            out.put("bundleId", bundle.getId().toString());
            out.put("remoteId", bundle.getRemoteId());
            out.put("wouldLink", true);
            out.put("cue", CUE);
            return out;
        }

        UUID capsuleId = parseUuid(sealResult, "id");
        if (capsuleId == null) {
            throw new IllegalStateException("seal did not return capsule id");
        }

        EuBundleCapsuleLinkEntity link = persistLink(tenantId, bundle.getId(), capsuleId,
                String.valueOf(sealResult.get("remoteId")),
                "LINKED", linkDetail(bundle));

        auditService.record("EU_BUNDLE_CAPSULE_SEAL", actor, "EuBundleCapsuleLink",
                link.getId().toString(), "bundle=" + bundle.getId() + " capsule=" + capsuleId, tenantId);

        Map<String, Object> out = new LinkedHashMap<>(sealResult);
        out.put("sealed", true);
        out.put("bundleId", bundle.getId().toString());
        out.put("remoteId", bundle.getRemoteId());
        out.put("link", linkView(link));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        EuAuditorBundleService bundleService = requireBundleService();

        int bundlesEnsured = 0;
        if (forceSeed && !dryRun) {
            Map<String, Object> gen = bundleService.generate(Map.of("dryRun", false), tenantId, actor);
            bundlesEnsured = gen.get("id") != null ? 1 : 0;
        }

        Map<String, Object> sealResult = Map.of("skipped", true);
        EuBundleCapsuleLinkEntity link = null;
        int sealed = 0;
        if (!dryRun) {
            requireCapsuleService().ensureKey(tenantId, actor);
            sealResult = seal(Map.of("dryRun", false), tenantId, actor);
            sealed = Boolean.TRUE.equals(sealResult.get("sealed")) ? 1 : 0;
            if (sealResult.get("link") instanceof Map<?, ?> lv) {
                link = linkRepository.findById(UUID.fromString(String.valueOf(lv.get("id")))).orElse(null);
            }
        }

        if (!dryRun) {
            recordRun(tenantId, forceSeed ? "bridge-forceSeed" : "bridge-sync", false,
                    link != null ? 1 : 0, sealed,
                    "bundles=" + bundlesEnsured + " sealed=" + sealed, actor);
            auditService.record("EU_BUNDLE_CAPSULE_SYNC", actor, "EuBundleCapsuleSyncRun", null,
                    "bundles=" + bundlesEnsured + " sealed=" + sealed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", forceSeed ? "bridge-forceSeed" : "bridge-sync");
        out.put("bundlesEnsured", bundlesEnsured);
        out.put("sealed", sealed);
        out.put("seal", sealResult);
        if (link != null) out.put("link", linkView(link));
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to generate bundle + seal + link" : CUE);
        return out;
    }

    private EuAuditorBundleEntity resolveBundle(UUID tenantId, UUID bundleId) {
        if (bundleId != null) {
            return bundleRepository.findById(bundleId)
                    .filter(b -> tenantId == null || tenantId.equals(b.getTenantId()))
                    .filter(b -> SEALABLE.contains(nullToEmpty(b.getStatus()).toUpperCase(Locale.ROOT)))
                    .orElse(null);
        }
        for (EuAuditorBundleEntity b : bundlesFor(tenantId)) {
            if (SEALABLE.contains(nullToEmpty(b.getStatus()).toUpperCase(Locale.ROOT))) {
                return b;
            }
        }
        return null;
    }

    private List<EuAuditorBundleEntity> bundlesFor(UUID tenantId) {
        return tenantId == null
                ? bundleRepository.findAllByOrderByCreatedAtDesc()
                : bundleRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private Map<String, Object> buildBundlePayload(EuAuditorBundleEntity bundle) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "EVIDENCE_CAPSULE_EU_AUDITOR_BUNDLE");
        out.put("wave", 167);
        out.put("bundleId", bundle.getId().toString());
        out.put("remoteId", bundle.getRemoteId());
        out.put("status", bundle.getStatus());
        out.put("summaryJson", bundle.getSummaryJson());
        out.put("generatedAt", Instant.now().toString());
        out.put("cue", CUE);
        return out;
    }

    private EuBundleCapsuleLinkEntity persistLink(UUID tenantId, UUID bundleId, UUID capsuleId,
                                                   String remoteId, String status, String detail) {
        EuBundleCapsuleLinkEntity link = new EuBundleCapsuleLinkEntity();
        link.setId(UUID.randomUUID());
        link.setTenantId(tenantId);
        link.setBundleId(bundleId);
        link.setCapsuleId(capsuleId);
        link.setRemoteId(remoteId);
        link.setStatus(status);
        link.setDetail(detail);
        link.setCreatedAt(Instant.now());
        return linkRepository.save(link);
    }

    private static String linkDetail(EuAuditorBundleEntity bundle) {
        return "bundle=" + bundle.getRemoteId() + " status=" + bundle.getStatus();
    }

    private List<EuBundleCapsuleLinkEntity> linksFor(UUID tenantId) {
        return tenantId == null
                ? linkRepository.findAllByOrderByCreatedAtDesc()
                : linkRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int linksCreated, int sealed,
                           String detail, String actor) {
        EuBundleCapsuleSyncRunEntity run = new EuBundleCapsuleSyncRunEntity();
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
        List<EuBundleCapsuleSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuBundleCapsuleSyncRunEntity r : runs) {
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

    private EuAuditorBundleService requireBundleService() {
        EuAuditorBundleService svc = bundleServiceProvider.getIfAvailable();
        if (svc == null) {
            throw new IllegalStateException("EuAuditorBundleService unavailable");
        }
        return svc;
    }

    private static Map<String, Object> linkView(EuBundleCapsuleLinkEntity l) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", l.getId().toString());
        m.put("tenantId", l.getTenantId() == null ? null : l.getTenantId().toString());
        m.put("bundleId", l.getBundleId().toString());
        m.put("capsuleId", l.getCapsuleId().toString());
        m.put("remoteId", l.getRemoteId());
        m.put("status", l.getStatus());
        m.put("detail", l.getDetail());
        m.put("createdAt", l.getCreatedAt() == null ? null : l.getCreatedAt().toString());
        return m;
    }

    private static Map<String, Object> runView(EuBundleCapsuleSyncRunEntity r) {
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

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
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
