package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.Nis2AuthorityCapsuleLinkEntity;
import com.vulnscan.core.entity.Nis2AuthorityCapsuleSyncRunEntity;
import com.vulnscan.core.entity.Nis2AuthorityPackEntity;
import com.vulnscan.core.repository.Nis2AuthorityCapsuleLinkRepository;
import com.vulnscan.core.repository.Nis2AuthorityCapsuleSyncRunRepository;
import com.vulnscan.core.repository.Nis2AuthorityPackRepository;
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
 * Wave 159 — NIS2 authority pack → evidence capsule seal bridge lite.
 * Seals Wave 150 authority notification packs into Wave 137 evidence capsules.
 * Not national CSIRT portal SaaS / not live ENISA/CSIRT filing / not eIDAS.
 */
@Service
public class Nis2AuthorityCapsuleBridgeService {

    public static final String CUE =
            "NIS2 authority-capsule seal bridge lite — not national CSIRT portal SaaS / not live ENISA filing / not eIDAS";

    private static final Set<String> SEALABLE = Set.of("READY", "EXPORTED", "DELIVERED");

    private final Nis2AuthorityCapsuleLinkRepository linkRepository;
    private final Nis2AuthorityCapsuleSyncRunRepository syncRunRepository;
    private final Nis2AuthorityPackRepository packRepository;
    private final AuditService auditService;
    private final ObjectProvider<Nis2AuthorityNotificationPackService> packServiceProvider;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider;

    public Nis2AuthorityCapsuleBridgeService(Nis2AuthorityCapsuleLinkRepository linkRepository,
                                               Nis2AuthorityCapsuleSyncRunRepository syncRunRepository,
                                               Nis2AuthorityPackRepository packRepository,
                                               AuditService auditService,
                                               ObjectProvider<Nis2AuthorityNotificationPackService> packServiceProvider,
                                               ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider) {
        this.linkRepository = linkRepository;
        this.syncRunRepository = syncRunRepository;
        this.packRepository = packRepository;
        this.auditService = auditService;
        this.packServiceProvider = packServiceProvider;
        this.capsuleServiceProvider = capsuleServiceProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listLinks(UUID tenantId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (Nis2AuthorityCapsuleLinkEntity link : linksFor(tenantId)) {
            if (st != null && !st.equals(link.getStatus())) continue;
            items.add(linkView(link));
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
        List<Nis2AuthorityCapsuleLinkEntity> all = linksFor(tenantId);
        int linked = 0, failed = 0;
        for (Nis2AuthorityCapsuleLinkEntity l : all) {
            if ("FAILED".equals(l.getStatus())) failed++;
            else linked++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("linked", linked);
        out.put("failed", failed);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 159);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        SignedEvidenceCapsuleService capsuleService = capsuleServiceProvider.getIfAvailable();
        Nis2AuthorityNotificationPackService packService = packServiceProvider.getIfAvailable();

        Map<String, Object> capsuleReady = capsuleService != null
                ? capsuleService.readiness(tenantId) : Map.of("keysActive", false);
        Map<String, Object> packReady = packService != null
                ? packService.summary(tenantId) : Map.of("ready", 0);

        List<String> gaps = new ArrayList<>();
        if (!Boolean.TRUE.equals(capsuleReady.get("keysActive"))) {
            gaps.add("Ensure evidence signing key before sealing");
        }
        if (intVal(packReady.get("ready")) == 0 && intVal(packReady.get("exported")) == 0) {
            gaps.add("No READY/EXPORTED authority packs — run sync/generate first");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("keysActive", capsuleReady.get("keysActive"));
        out.put("authorityPacksReady", packReady.get("ready"));
        out.put("authorityPacksExported", packReady.get("exported"));
        out.put("linkCount", linksFor(tenantId).size());
        out.put("canSeal", capsuleService != null && packService != null);
        out.put("gaps", gaps);
        out.put("wave", 159);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> seal(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        UUID packId = parseUuid(body, "packId");

        Nis2AuthorityPackEntity pack = resolvePack(tenantId, packId);
        if (pack == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("sealed", false);
            out.put("reason", "no READY/EXPORTED authority pack found — run sync/generate first");
            out.put("dryRun", dryRun);
            out.put("cue", CUE);
            return out;
        }

        SignedEvidenceCapsuleService capsuleService = requireCapsuleService();
        capsuleService.ensureKey(tenantId, actor);

        Map<String, Object> sealBody = new LinkedHashMap<>();
        sealBody.put("capsuleType", "NIS2_AUTHORITY");
        sealBody.put("dryRun", dryRun);
        sealBody.put("sourceId", pack.getId().toString());
        sealBody.put("payload", buildPackPayload(pack));

        Map<String, Object> sealResult = capsuleService.seal(sealBody, tenantId, actor);

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>(sealResult);
            out.put("packId", pack.getId().toString());
            out.put("packType", pack.getPackType());
            out.put("wouldLink", true);
            out.put("cue", CUE);
            return out;
        }

        UUID capsuleId = parseUuid(sealResult, "id");
        if (capsuleId == null) {
            throw new IllegalStateException("seal did not return capsule id");
        }

        Nis2AuthorityCapsuleLinkEntity link = persistLink(tenantId, pack.getId(), capsuleId,
                String.valueOf(sealResult.get("remoteId")),
                "LINKED", linkDetail(pack));

        auditService.record("NIS2_AUTHORITY_CAPSULE_SEAL", actor, "Nis2AuthorityCapsuleLink",
                link.getId().toString(), "pack=" + pack.getId() + " capsule=" + capsuleId, tenantId);

        Map<String, Object> out = new LinkedHashMap<>(sealResult);
        out.put("sealed", true);
        out.put("packId", pack.getId().toString());
        out.put("packType", pack.getPackType());
        out.put("link", linkView(link));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Nis2AuthorityNotificationPackService packService = requirePackService();

        int packsEnsured = 0;
        if (forceSeed && !dryRun) {
            Map<String, Object> sync = packService.syncPacks(
                    Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            packsEnsured = intVal(sync.get("upserted"));
            packService.generatePack(Map.of("packType", "FULL", "dryRun", false), tenantId, actor);
        }

        Map<String, Object> sealResult = Map.of("skipped", true);
        Nis2AuthorityCapsuleLinkEntity link = null;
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
                    "packs=" + packsEnsured + " sealed=" + sealed, actor);
            auditService.record("NIS2_AUTHORITY_CAPSULE_SYNC", actor, "Nis2AuthorityCapsuleSyncRun", null,
                    "packs=" + packsEnsured + " sealed=" + sealed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", forceSeed ? "bridge-forceSeed" : "bridge-sync");
        out.put("packsEnsured", packsEnsured);
        out.put("sealed", sealed);
        out.put("seal", sealResult);
        if (link != null) out.put("link", linkView(link));
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to seed packs + seal + link" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        SignedEvidenceCapsuleService capsuleService = requireCapsuleService();
        Nis2AuthorityNotificationPackService packService = requirePackService();

        Map<String, Object> keyResult = capsuleService.ensureKey(tenantId, actor);

        Map<String, Object> packSync = dryRun
                ? Map.of("skipped", true)
                : packService.syncPacks(Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);

        Map<String, Object> packGen = dryRun
                ? Map.of("skipped", true)
                : packService.generatePack(Map.of("packType", "FULL", "dryRun", false), tenantId, actor);

        Map<String, Object> sealResult = dryRun
                ? Map.of("skipped", true)
                : seal(Map.of("dryRun", false), tenantId, actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", keyResult);
        out.put("packSync", packSync);
        out.put("packGenerate", packGen);
        out.put("seal", sealResult);
        out.put("cue", CUE);
        return out;
    }

    private Nis2AuthorityPackEntity resolvePack(UUID tenantId, UUID packId) {
        if (packId != null) {
            return packRepository.findById(packId)
                    .filter(p -> tenantId == null || tenantId.equals(p.getTenantId()))
                    .filter(this::isSealable)
                    .orElse(null);
        }
        for (Nis2AuthorityPackEntity p : sealablePacks(tenantId)) {
            return p;
        }
        return null;
    }

    private List<Nis2AuthorityPackEntity> sealablePacks(UUID tenantId) {
        List<Nis2AuthorityPackEntity> all = tenantId == null
                ? packRepository.findAllByOrderByCreatedAtDesc()
                : packRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Nis2AuthorityPackEntity> out = new ArrayList<>();
        for (Nis2AuthorityPackEntity p : all) {
            if (isSealable(p)) out.add(p);
        }
        return out;
    }

    private boolean isSealable(Nis2AuthorityPackEntity p) {
        return p.getStatus() != null && SEALABLE.contains(p.getStatus().toUpperCase(Locale.ROOT));
    }

    private Map<String, Object> buildPackPayload(Nis2AuthorityPackEntity pack) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "EVIDENCE_CAPSULE_NIS2_AUTHORITY");
        out.put("wave", 159);
        out.put("packId", pack.getId().toString());
        out.put("remoteId", pack.getRemoteId());
        out.put("packType", pack.getPackType());
        out.put("title", pack.getTitle());
        out.put("status", pack.getStatus());
        out.put("authorityName", pack.getAuthorityName());
        out.put("memberState", pack.getMemberState());
        out.put("incidentId", pack.getIncidentId() == null ? null : pack.getIncidentId().toString());
        out.put("notLiveFiling", true);
        out.put("generatedAt", Instant.now().toString());
        out.put("cue", CUE);
        return out;
    }

    private Nis2AuthorityCapsuleLinkEntity persistLink(UUID tenantId, UUID packId, UUID capsuleId,
                                                         String remoteId, String status, String detail) {
        Nis2AuthorityCapsuleLinkEntity link = new Nis2AuthorityCapsuleLinkEntity();
        link.setId(UUID.randomUUID());
        link.setTenantId(tenantId);
        link.setPackId(packId);
        link.setCapsuleId(capsuleId);
        link.setRemoteId(remoteId);
        link.setStatus(status);
        link.setDetail(detail);
        link.setCreatedAt(Instant.now());
        return linkRepository.save(link);
    }

    private static String linkDetail(Nis2AuthorityPackEntity pack) {
        return "pack=" + pack.getPackType()
                + " status=" + pack.getStatus()
                + " memberState=" + pack.getMemberState();
    }

    private List<Nis2AuthorityCapsuleLinkEntity> linksFor(UUID tenantId) {
        return tenantId == null
                ? linkRepository.findAllByOrderByCreatedAtDesc()
                : linkRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int linksCreated, int sealed,
                           String detail, String actor) {
        Nis2AuthorityCapsuleSyncRunEntity run = new Nis2AuthorityCapsuleSyncRunEntity();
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
        List<Nis2AuthorityCapsuleSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (Nis2AuthorityCapsuleSyncRunEntity r : runs) {
            out.add(runView(r));
            if (out.size() >= limit) break;
        }
        return out;
    }

    private SignedEvidenceCapsuleService requireCapsuleService() {
        SignedEvidenceCapsuleService svc = capsuleServiceProvider.getIfAvailable();
        if (svc == null) throw new IllegalStateException("SignedEvidenceCapsuleService unavailable");
        return svc;
    }

    private Nis2AuthorityNotificationPackService requirePackService() {
        Nis2AuthorityNotificationPackService svc = packServiceProvider.getIfAvailable();
        if (svc == null) throw new IllegalStateException("Nis2AuthorityNotificationPackService unavailable");
        return svc;
    }

    private static Map<String, Object> linkView(Nis2AuthorityCapsuleLinkEntity l) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", l.getId().toString());
        m.put("tenantId", l.getTenantId() == null ? null : l.getTenantId().toString());
        m.put("packId", l.getPackId().toString());
        m.put("capsuleId", l.getCapsuleId().toString());
        m.put("remoteId", l.getRemoteId());
        m.put("status", l.getStatus());
        m.put("detail", l.getDetail());
        m.put("createdAt", l.getCreatedAt() == null ? null : l.getCreatedAt().toString());
        return m;
    }

    private static Map<String, Object> runView(Nis2AuthorityCapsuleSyncRunEntity r) {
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
        return "true".equalsIgnoreCase(String.valueOf(v)) || "1".equals(String.valueOf(v));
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
