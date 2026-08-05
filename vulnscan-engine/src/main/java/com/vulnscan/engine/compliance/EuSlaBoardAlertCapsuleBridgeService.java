package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.EuSlaBoardAlertCapsuleLinkEntity;
import com.vulnscan.core.entity.EuSlaBoardAlertCapsuleSyncRunEntity;
import com.vulnscan.core.entity.EuSlaBoardAlertEntity;
import com.vulnscan.core.repository.EuSlaBoardAlertCapsuleLinkRepository;
import com.vulnscan.core.repository.EuSlaBoardAlertCapsuleSyncRunRepository;
import com.vulnscan.core.repository.EuSlaBoardAlertRepository;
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
 * Wave 176 — EU SLA board alert → evidence capsule seal bridge lite.
 * Not SOAR / not eIDAS / not SIEM.
 */
@Service
public class EuSlaBoardAlertCapsuleBridgeService {

    public static final String CUE =
            "EU SLA board alert-capsule seal bridge lite — not SOAR / not eIDAS / not SIEM";

    private static final Set<String> SEALABLE = Set.of("OPEN_COUNT_RISE", "CRITICAL_SLA", "INTAKE_ABUSE");

    private final EuSlaBoardAlertCapsuleLinkRepository linkRepository;
    private final EuSlaBoardAlertCapsuleSyncRunRepository syncRunRepository;
    private final EuSlaBoardAlertRepository alertRepository;
    private final AuditService auditService;
    private final ObjectProvider<EuSlaBoardAlertService> alertServiceProvider;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider;

    public EuSlaBoardAlertCapsuleBridgeService(EuSlaBoardAlertCapsuleLinkRepository linkRepository,
                                               EuSlaBoardAlertCapsuleSyncRunRepository syncRunRepository,
                                               EuSlaBoardAlertRepository alertRepository,
                                               AuditService auditService,
                                               ObjectProvider<EuSlaBoardAlertService> alertServiceProvider,
                                               ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider) {
        this.linkRepository = linkRepository;
        this.syncRunRepository = syncRunRepository;
        this.alertRepository = alertRepository;
        this.auditService = auditService;
        this.alertServiceProvider = alertServiceProvider;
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
        for (EuSlaBoardAlertCapsuleLinkEntity link : linksFor(tenantId)) {
            if (st != null && !st.equals(link.getStatus())) continue;
            items.add(linkView(link));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 176);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuSlaBoardAlertCapsuleLinkEntity> all = linksFor(tenantId);
        int linked = 0, failed = 0;
        for (EuSlaBoardAlertCapsuleLinkEntity l : all) {
            if ("FAILED".equals(l.getStatus())) failed++;
            else linked++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("linked", linked);
        out.put("failed", failed);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 176);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        SignedEvidenceCapsuleService capsuleService = capsuleServiceProvider.getIfAvailable();
        EuSlaBoardAlertService alertService = alertServiceProvider.getIfAvailable();
        Map<String, Object> capsuleReady = capsuleService != null
                ? capsuleService.readiness(tenantId) : Map.of("keysActive", false);
        Map<String, Object> alertSum = alertService != null
                ? alertService.summary(tenantId) : Map.of("open", 0);
        List<String> gaps = new ArrayList<>();
        if (!Boolean.TRUE.equals(capsuleReady.get("keysActive"))) {
            gaps.add("Ensure evidence signing key before sealing");
        }
        if (intVal(alertSum.get("open")) == 0) {
            gaps.add("No OPEN SLA board alerts — run evaluate or sync forceSeed");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("keysActive", capsuleReady.get("keysActive"));
        out.put("openAlerts", alertSum.get("open"));
        out.put("linkCount", linksFor(tenantId).size());
        out.put("canSeal", capsuleService != null && alertService != null);
        out.put("gaps", gaps);
        out.put("wave", 176);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> seal(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        UUID alertId = parseUuid(body, "alertId");
        EuSlaBoardAlertEntity alert = resolveAlert(tenantId, alertId);
        if (alert == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("sealed", false);
            out.put("reason", "no OPEN sealable SLA board alert — run evaluate or sync first");
            out.put("dryRun", dryRun);
            out.put("wave", 176);
            out.put("cue", CUE);
            return out;
        }
        SignedEvidenceCapsuleService capsuleService = requireCapsuleService();
        capsuleService.ensureKey(tenantId, actor);
        Map<String, Object> sealBody = new LinkedHashMap<>();
        sealBody.put("capsuleType", "ALERT");
        sealBody.put("dryRun", dryRun);
        sealBody.put("sourceId", alert.getId().toString());
        sealBody.put("payload", buildAlertPayload(alert));
        Map<String, Object> sealResult = capsuleService.seal(sealBody, tenantId, actor);
        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>(sealResult);
            out.put("alertId", alert.getId().toString());
            out.put("alertType", alert.getAlertType());
            out.put("wouldLink", true);
            out.put("wave", 176);
            out.put("cue", CUE);
            return out;
        }
        UUID capsuleId = parseUuid(sealResult, "id");
        if (capsuleId == null) throw new IllegalStateException("seal did not return capsule id");
        EuSlaBoardAlertCapsuleLinkEntity link = persistLink(tenantId, alert.getId(), capsuleId,
                String.valueOf(sealResult.get("remoteId")), "LINKED",
                "type=" + alert.getAlertType() + " status=" + alert.getStatus());
        auditService.record("EU_SLA_ALERT_CAPSULE_SEAL", actor, "EuSlaBoardAlertCapsuleLink",
                link.getId().toString(), "alert=" + alert.getId() + " capsule=" + capsuleId, tenantId);
        Map<String, Object> out = new LinkedHashMap<>(sealResult);
        out.put("sealed", true);
        out.put("alertId", alert.getId().toString());
        out.put("alertType", alert.getAlertType());
        out.put("link", linkView(link));
        out.put("wave", 176);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        EuSlaBoardAlertService alertService = alertServiceProvider.getIfAvailable();
        int alertsCreated = 0;
        if (forceSeed && !dryRun && alertService != null) {
            Map<String, Object> eval = alertService.evaluate(
                    Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            alertsCreated = intVal(eval.get("alertsCreated"));
        }
        Map<String, Object> sealResult = Map.of("skipped", true);
        int sealed = 0;
        EuSlaBoardAlertCapsuleLinkEntity link = null;
        if (!dryRun) {
            requireCapsuleService().ensureKey(tenantId, actor);
            sealResult = seal(Map.of("dryRun", false), tenantId, actor);
            sealed = Boolean.TRUE.equals(sealResult.get("sealed")) ? 1 : 0;
            if (sealResult.get("link") instanceof Map<?, ?> lv && lv.get("id") != null) {
                link = linkRepository.findById(UUID.fromString(String.valueOf(lv.get("id")))).orElse(null);
            }
            recordRun(tenantId, forceSeed ? "bridge-forceSeed" : "bridge-sync", false,
                    link != null ? 1 : 0, sealed, "alerts=" + alertsCreated + " sealed=" + sealed, actor);
            auditService.record("EU_SLA_ALERT_CAPSULE_SYNC", actor, "EuSlaBoardAlertCapsuleSyncRun",
                    null, "alerts=" + alertsCreated + " sealed=" + sealed, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", forceSeed ? "bridge-forceSeed" : "bridge-sync");
        out.put("alertsCreated", alertsCreated);
        out.put("sealed", sealed);
        out.put("seal", sealResult);
        if (link != null) out.put("link", linkView(link));
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 176);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to evaluate + seal" : CUE);
        return out;
    }

    private EuSlaBoardAlertEntity resolveAlert(UUID tenantId, UUID alertId) {
        if (alertId != null) {
            return alertRepository.findById(alertId)
                    .filter(a -> tenantId == null || tenantId.equals(a.getTenantId()))
                    .filter(this::isSealable)
                    .orElse(null);
        }
        for (EuSlaBoardAlertEntity a : alertsFor(tenantId)) {
            if (isSealable(a)) return a;
        }
        return null;
    }

    private boolean isSealable(EuSlaBoardAlertEntity a) {
        if (a.getStatus() == null || !"OPEN".equalsIgnoreCase(a.getStatus())) return false;
        String t = a.getAlertType() == null ? "" : a.getAlertType().toUpperCase(Locale.ROOT);
        return SEALABLE.contains(t);
    }

    private List<EuSlaBoardAlertEntity> alertsFor(UUID tenantId) {
        return tenantId == null
                ? alertRepository.findAllByOrderByCreatedAtDesc()
                : alertRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private Map<String, Object> buildAlertPayload(EuSlaBoardAlertEntity alert) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "EVIDENCE_CAPSULE_EU_SLA_BOARD_ALERT");
        out.put("wave", 176);
        out.put("alertId", alert.getId().toString());
        out.put("alertType", alert.getAlertType());
        out.put("previousOpenTotal", alert.getPreviousOpenTotal());
        out.put("currentOpenTotal", alert.getCurrentOpenTotal());
        out.put("status", alert.getStatus());
        out.put("detail", alert.getDetail());
        out.put("sealedAt", Instant.now().toString());
        out.put("cue", CUE);
        return out;
    }

    private EuSlaBoardAlertCapsuleLinkEntity persistLink(UUID tenantId, UUID alertId, UUID capsuleId,
                                                         String remoteId, String status, String detail) {
        EuSlaBoardAlertCapsuleLinkEntity link = new EuSlaBoardAlertCapsuleLinkEntity();
        link.setId(UUID.randomUUID());
        link.setTenantId(tenantId);
        link.setAlertId(alertId);
        link.setCapsuleId(capsuleId);
        link.setRemoteId(remoteId);
        link.setStatus(status);
        link.setDetail(detail);
        link.setCreatedAt(Instant.now());
        return linkRepository.save(link);
    }

    private List<EuSlaBoardAlertCapsuleLinkEntity> linksFor(UUID tenantId) {
        return tenantId == null
                ? linkRepository.findAllByOrderByCreatedAtDesc()
                : linkRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int linksCreated, int sealed,
                           String detail, String actor) {
        EuSlaBoardAlertCapsuleSyncRunEntity run = new EuSlaBoardAlertCapsuleSyncRunEntity();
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
        List<EuSlaBoardAlertCapsuleSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuSlaBoardAlertCapsuleSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("linksCreated", r.getLinksCreated());
            m.put("sealed", r.getSealed());
            m.put("detail", r.getDetail());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private SignedEvidenceCapsuleService requireCapsuleService() {
        SignedEvidenceCapsuleService svc = capsuleServiceProvider.getIfAvailable();
        if (svc == null) throw new IllegalStateException("SignedEvidenceCapsuleService unavailable");
        return svc;
    }

    private static Map<String, Object> linkView(EuSlaBoardAlertCapsuleLinkEntity l) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", l.getId().toString());
        m.put("tenantId", l.getTenantId() == null ? null : l.getTenantId().toString());
        m.put("alertId", l.getAlertId().toString());
        m.put("capsuleId", l.getCapsuleId().toString());
        m.put("remoteId", l.getRemoteId());
        m.put("status", l.getStatus());
        m.put("detail", l.getDetail());
        m.put("createdAt", l.getCreatedAt() == null ? null : l.getCreatedAt().toString());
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
        try { return Integer.parseInt(String.valueOf(v)); }
        catch (NumberFormatException e) { return 0; }
    }
}
