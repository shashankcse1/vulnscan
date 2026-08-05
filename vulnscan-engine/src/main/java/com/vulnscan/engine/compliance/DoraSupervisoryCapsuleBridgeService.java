package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.DoraSupervisoryCapsuleLinkEntity;
import com.vulnscan.core.entity.DoraSupervisoryCapsuleSyncRunEntity;
import com.vulnscan.core.entity.DoraSupervisoryPackEntity;
import com.vulnscan.core.repository.DoraSupervisoryCapsuleLinkRepository;
import com.vulnscan.core.repository.DoraSupervisoryCapsuleSyncRunRepository;
import com.vulnscan.core.repository.DoraSupervisoryPackRepository;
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
 * Wave 163 — DORA supervisory pack → evidence capsule seal bridge lite.
 * Seals Wave 152 READY/EXPORTED supervisory packs into Wave 137 evidence capsules.
 * Not ESMA filing / not eIDAS / not SOAR.
 */
@Service
public class DoraSupervisoryCapsuleBridgeService {

    public static final String CUE =
            "DORA supervisory-capsule seal bridge lite — not ESMA filing / not eIDAS / not SOAR";

    private static final Set<String> SEALABLE = Set.of("READY", "EXPORTED", "DELIVERED");

    private final DoraSupervisoryCapsuleLinkRepository linkRepository;
    private final DoraSupervisoryCapsuleSyncRunRepository syncRunRepository;
    private final DoraSupervisoryPackRepository packRepository;
    private final AuditService auditService;
    private final ObjectProvider<DoraSupervisoryExportService> packServiceProvider;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider;

    public DoraSupervisoryCapsuleBridgeService(DoraSupervisoryCapsuleLinkRepository linkRepository,
                                                 DoraSupervisoryCapsuleSyncRunRepository syncRunRepository,
                                                 DoraSupervisoryPackRepository packRepository,
                                                 AuditService auditService,
                                                 ObjectProvider<DoraSupervisoryExportService> packServiceProvider,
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
        for (DoraSupervisoryCapsuleLinkEntity link : linksFor(tenantId)) {
            if (st != null && !st.equals(link.getStatus())) continue;
            items.add(linkView(link));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 163);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<DoraSupervisoryCapsuleLinkEntity> all = linksFor(tenantId);
        int linked = 0, failed = 0;
        for (DoraSupervisoryCapsuleLinkEntity l : all) {
            if ("FAILED".equals(l.getStatus())) failed++;
            else linked++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("linked", linked);
        out.put("failed", failed);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 163);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        SignedEvidenceCapsuleService capsuleService = capsuleServiceProvider.getIfAvailable();
        DoraSupervisoryExportService packService = packServiceProvider.getIfAvailable();

        Map<String, Object> capsuleReady = capsuleService != null
                ? capsuleService.readiness(tenantId) : Map.of("keysActive", false);
        Map<String, Object> packReady = packService != null
                ? packService.summary(tenantId) : Map.of("ready", 0);

        List<String> gaps = new ArrayList<>();
        if (!Boolean.TRUE.equals(capsuleReady.get("keysActive"))) {
            gaps.add("Ensure evidence signing key before sealing");
        }
        if (intVal(packReady.get("ready")) == 0 && intVal(packReady.get("exported")) == 0) {
            gaps.add("No READY/EXPORTED supervisory packs — run sync/generate first");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("keysActive", capsuleReady.get("keysActive"));
        out.put("supervisoryPacksReady", packReady.get("ready"));
        out.put("supervisoryPacksExported", packReady.get("exported"));
        out.put("linkCount", linksFor(tenantId).size());
        out.put("canSeal", capsuleService != null && packService != null);
        out.put("gaps", gaps);
        out.put("wave", 163);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> seal(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        UUID packId = parseUuid(body, "packId");

        DoraSupervisoryPackEntity pack = resolvePack(tenantId, packId);
        if (pack == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("sealed", false);
            out.put("reason", "no READY/EXPORTED supervisory pack found — run sync/generate first");
            out.put("dryRun", dryRun);
            out.put("cue", CUE);
            return out;
        }

        SignedEvidenceCapsuleService capsuleService = requireCapsuleService();
        capsuleService.ensureKey(tenantId, actor);

        Map<String, Object> sealBody = new LinkedHashMap<>();
        sealBody.put("capsuleType", "DORA_SUPERVISORY");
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

        DoraSupervisoryCapsuleLinkEntity link = persistLink(tenantId, pack.getId(), capsuleId,
                String.valueOf(sealResult.get("remoteId")),
                "LINKED", linkDetail(pack));

        auditService.record("DORA_SUPERVISORY_CAPSULE_SEAL", actor, "DoraSupervisoryCapsuleLink",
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

        DoraSupervisoryExportService packService = requirePackService();

        int packsEnsured = 0;
        if (forceSeed && !dryRun) {
            Map<String, Object> sync = packService.syncPacks(
                    Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            packsEnsured = intVal(sync.get("upserted"));
            packService.generatePack(Map.of("packType", "FULL", "dryRun", false), tenantId, actor);
        }

        Map<String, Object> sealResult = Map.of("skipped", true);
        DoraSupervisoryCapsuleLinkEntity link = null;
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
            auditService.record("DORA_SUPERVISORY_CAPSULE_SYNC", actor, "DoraSupervisoryCapsuleSyncRun", null,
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
        DoraSupervisoryExportService packService = requirePackService();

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

    private DoraSupervisoryPackEntity resolvePack(UUID tenantId, UUID packId) {
        if (packId != null) {
            return packRepository.findById(packId)
                    .filter(p -> tenantId == null || tenantId.equals(p.getTenantId()))
                    .filter(this::isSealable)
                    .orElse(null);
        }
        for (DoraSupervisoryPackEntity p : sealablePacks(tenantId)) {
            return p;
        }
        return null;
    }

    private List<DoraSupervisoryPackEntity> sealablePacks(UUID tenantId) {
        List<DoraSupervisoryPackEntity> all = tenantId == null
                ? packRepository.findAllByOrderByCreatedAtDesc()
                : packRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<DoraSupervisoryPackEntity> out = new ArrayList<>();
        for (DoraSupervisoryPackEntity p : all) {
            if (isSealable(p)) out.add(p);
        }
        return out;
    }

    private boolean isSealable(DoraSupervisoryPackEntity p) {
        return p.getStatus() != null && SEALABLE.contains(p.getStatus().toUpperCase(Locale.ROOT));
    }

    private Map<String, Object> buildPackPayload(DoraSupervisoryPackEntity pack) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "EVIDENCE_CAPSULE_DORA_SUPERVISORY");
        out.put("wave", 163);
        out.put("packId", pack.getId().toString());
        out.put("remoteId", pack.getRemoteId());
        out.put("packType", pack.getPackType());
        out.put("title", pack.getTitle());
        out.put("status", pack.getStatus());
        out.put("authorityName", pack.getAuthorityName());
        out.put("memberState", pack.getMemberState());
        out.put("notLiveFiling", true);
        out.put("generatedAt", Instant.now().toString());
        out.put("cue", CUE);
        return out;
    }

    private DoraSupervisoryCapsuleLinkEntity persistLink(UUID tenantId, UUID packId, UUID capsuleId,
                                                           String remoteId, String status, String detail) {
        DoraSupervisoryCapsuleLinkEntity link = new DoraSupervisoryCapsuleLinkEntity();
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

    private static String linkDetail(DoraSupervisoryPackEntity pack) {
        return "pack=" + pack.getPackType()
                + " status=" + pack.getStatus()
                + " memberState=" + pack.getMemberState();
    }

    private List<DoraSupervisoryCapsuleLinkEntity> linksFor(UUID tenantId) {
        return tenantId == null
                ? linkRepository.findAllByOrderByCreatedAtDesc()
                : linkRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int linksCreated, int sealed,
                           String detail, String actor) {
        DoraSupervisoryCapsuleSyncRunEntity run = new DoraSupervisoryCapsuleSyncRunEntity();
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
        List<DoraSupervisoryCapsuleSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (DoraSupervisoryCapsuleSyncRunEntity r : runs) {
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

    private DoraSupervisoryExportService requirePackService() {
        DoraSupervisoryExportService svc = packServiceProvider.getIfAvailable();
        if (svc == null) throw new IllegalStateException("DoraSupervisoryExportService unavailable");
        return svc;
    }

    private static Map<String, Object> linkView(DoraSupervisoryCapsuleLinkEntity l) {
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

    private static Map<String, Object> runView(DoraSupervisoryCapsuleSyncRunEntity r) {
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
