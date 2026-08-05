package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.EuAlertCapsuleLinkEntity;
import com.vulnscan.core.entity.EuAlertCapsuleSyncRunEntity;
import com.vulnscan.core.entity.EuComplianceAlertEntity;
import com.vulnscan.core.repository.EuAlertCapsuleLinkRepository;
import com.vulnscan.core.repository.EuAlertCapsuleSyncRunRepository;
import com.vulnscan.core.repository.EuComplianceAlertRepository;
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
import java.util.UUID;

/**
 * Wave 148 — EU grade-alert → evidence capsule seal bridge lite.
 * When Wave 142 alerts fire (or on demand), seal a Wave 137 evidence capsule
 * capturing grade-drop context for sneakernet audit.
 * Not SIEM playbook SaaS / not SOAR / not eIDAS.
 */
@Service
public class EuAlertCapsuleBridgeService {

    public static final String CUE =
            "EU alert-capsule seal bridge lite — not SIEM playbook SaaS / not SOAR / not eIDAS";

    private final EuAlertCapsuleLinkRepository linkRepository;
    private final EuAlertCapsuleSyncRunRepository syncRunRepository;
    private final EuComplianceAlertRepository alertRepository;
    private final AuditService auditService;
    private final ObjectProvider<EuComplianceAlertService> alertServiceProvider;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider;

    public EuAlertCapsuleBridgeService(EuAlertCapsuleLinkRepository linkRepository,
                                       EuAlertCapsuleSyncRunRepository syncRunRepository,
                                       EuComplianceAlertRepository alertRepository,
                                       AuditService auditService,
                                       ObjectProvider<EuComplianceAlertService> alertServiceProvider,
                                       ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider) {
        this.linkRepository = linkRepository;
        this.syncRunRepository = syncRunRepository;
        this.alertRepository = alertRepository;
        this.auditService = auditService;
        this.alertServiceProvider = alertServiceProvider;
        this.capsuleServiceProvider = capsuleServiceProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listLinks(UUID tenantId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuAlertCapsuleLinkEntity link : linksFor(tenantId)) {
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
        List<EuAlertCapsuleLinkEntity> all = linksFor(tenantId);
        int linked = 0, failed = 0;
        for (EuAlertCapsuleLinkEntity l : all) {
            if ("FAILED".equals(l.getStatus())) failed++;
            else linked++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("linked", linked);
        out.put("failed", failed);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 148);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        SignedEvidenceCapsuleService capsuleService = capsuleServiceProvider.getIfAvailable();
        EuComplianceAlertService alertService = alertServiceProvider.getIfAvailable();

        Map<String, Object> capsuleReady = capsuleService != null
                ? capsuleService.readiness(tenantId) : Map.of("keysActive", false);
        Map<String, Object> alertReady = alertService != null
                ? alertService.readiness(tenantId) : Map.of("openAlerts", 0);

        List<String> gaps = new ArrayList<>();
        if (!Boolean.TRUE.equals(capsuleReady.get("keysActive"))) {
            gaps.add("Ensure evidence signing key before sealing");
        }
        if (intVal(alertReady.get("openAlerts")) == 0) {
            gaps.add("No open EU alerts — run evaluate or sync bridge forceSeed");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("keysActive", capsuleReady.get("keysActive"));
        out.put("openAlerts", alertReady.get("openAlerts"));
        out.put("linkCount", linksFor(tenantId).size());
        out.put("canSeal", capsuleService != null && alertService != null);
        out.put("gaps", gaps);
        out.put("wave", 148);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> seal(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        UUID alertId = parseUuid(body, "alertId");

        EuComplianceAlertEntity alert = resolveAlert(tenantId, alertId);
        if (alert == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("sealed", false);
            out.put("reason", "no OPEN GRADE_DROP/SCORE_DROP alert found — run evaluate or sync first");
            out.put("dryRun", dryRun);
            out.put("cue", CUE);
            return out;
        }

        SignedEvidenceCapsuleService capsuleService = requireCapsuleService();
        capsuleService.ensureKey(tenantId, actor);

        String capsuleType = isGradeOrScoreDrop(alert) ? "ALERT" : "EU_READINESS";
        Map<String, Object> sealBody = new LinkedHashMap<>();
        sealBody.put("capsuleType", capsuleType);
        sealBody.put("dryRun", dryRun);
        sealBody.put("sourceId", alert.getId().toString());
        if ("ALERT".equals(capsuleType)) {
            sealBody.put("payload", buildAlertPayload(alert));
        }

        Map<String, Object> sealResult = capsuleService.seal(sealBody, tenantId, actor);

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>(sealResult);
            out.put("alertId", alert.getId().toString());
            out.put("alertType", alert.getAlertType());
            out.put("wouldLink", true);
            out.put("cue", CUE);
            return out;
        }

        UUID capsuleId = parseUuid(sealResult, "id");
        if (capsuleId == null) {
            throw new IllegalStateException("seal did not return capsule id");
        }

        EuAlertCapsuleLinkEntity link = persistLink(tenantId, alert.getId(), capsuleId,
                String.valueOf(sealResult.get("remoteId")),
                "LINKED", linkDetail(alert, capsuleType));

        auditService.record("EU_ALERT_CAPSULE_SEAL", actor, "EuAlertCapsuleLink", link.getId().toString(),
                "alert=" + alert.getId() + " capsule=" + capsuleId, tenantId);

        Map<String, Object> out = new LinkedHashMap<>(sealResult);
        out.put("sealed", true);
        out.put("alertId", alert.getId().toString());
        out.put("alertType", alert.getAlertType());
        out.put("link", linkView(link));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        EuComplianceAlertService alertService = requireAlertService();
        SignedEvidenceCapsuleService capsuleService = requireCapsuleService();

        int alertsCreated = 0;
        if (forceSeed && !dryRun) {
            Map<String, Object> eval = alertService.evaluate(
                    Map.of("forceSeedSnapshots", true, "dryRun", false), tenantId, actor);
            alertsCreated = intVal(eval.get("alertsCreated"));
        }

        Map<String, Object> sealResult = Map.of("skipped", true);
        EuAlertCapsuleLinkEntity link = null;
        int sealed = 0;
        if (!dryRun) {
            capsuleService.ensureKey(tenantId, actor);
            sealResult = seal(Map.of("dryRun", false), tenantId, actor);
            sealed = Boolean.TRUE.equals(sealResult.get("sealed")) ? 1 : 0;
            if (sealResult.get("link") instanceof Map<?, ?> lv) {
                link = linkRepository.findById(UUID.fromString(String.valueOf(lv.get("id")))).orElse(null);
            }
        }

        if (!dryRun) {
            recordRun(tenantId, forceSeed ? "bridge-forceSeed" : "bridge-sync", false,
                    link != null ? 1 : 0, sealed,
                    "alerts=" + alertsCreated + " sealed=" + sealed, actor);
            auditService.record("EU_ALERT_CAPSULE_SYNC", actor, "EuAlertCapsuleSyncRun", null,
                    "alerts=" + alertsCreated + " sealed=" + sealed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", forceSeed ? "bridge-forceSeed" : "bridge-sync");
        out.put("alertsCreated", alertsCreated);
        out.put("sealed", sealed);
        out.put("seal", sealResult);
        if (link != null) out.put("link", linkView(link));
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to seed alerts + seal + link" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);

        SignedEvidenceCapsuleService capsuleService = requireCapsuleService();
        EuComplianceAlertService alertService = requireAlertService();

        Map<String, Object> keyResult = capsuleService.ensureKey(tenantId, actor);

        Map<String, Object> evalResult = Map.of("skipped", true);
        if (!dryRun) {
            evalResult = alertService.evaluate(
                    Map.of("forceSeedSnapshots", true, "dryRun", false), tenantId, actor);
        }

        Map<String, Object> sealResult = dryRun
                ? Map.of("skipped", true)
                : seal(Map.of("dryRun", false), tenantId, actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", keyResult);
        out.put("evaluate", evalResult);
        out.put("seal", sealResult);
        out.put("cue", CUE);
        return out;
    }

    // --- internals ---

    private EuComplianceAlertEntity resolveAlert(UUID tenantId, UUID alertId) {
        if (alertId != null) {
            return alertRepository.findById(alertId)
                    .filter(a -> tenantId == null || tenantId.equals(a.getTenantId()))
                    .orElse(null);
        }
        for (EuComplianceAlertEntity a : openGradeScoreAlerts(tenantId)) {
            return a;
        }
        return null;
    }

    private List<EuComplianceAlertEntity> openGradeScoreAlerts(UUID tenantId) {
        List<EuComplianceAlertEntity> open = tenantId == null
                ? alertRepository.findAllByOrderByCreatedAtDesc().stream()
                    .filter(a -> "OPEN".equals(a.getStatus())).toList()
                : alertRepository.findByTenantIdAndStatusOrderByCreatedAtDesc(tenantId, "OPEN");
        List<EuComplianceAlertEntity> out = new ArrayList<>();
        for (EuComplianceAlertEntity a : open) {
            if (isGradeOrScoreDrop(a)) {
                out.add(a);
            }
        }
        return out;
    }

    private static boolean isGradeOrScoreDrop(EuComplianceAlertEntity alert) {
        String type = alert.getAlertType();
        return "GRADE_DROP".equals(type) || "SCORE_DROP".equals(type);
    }

    private Map<String, Object> buildAlertPayload(EuComplianceAlertEntity alert) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "EVIDENCE_CAPSULE_EU_ALERT");
        out.put("wave", 148);
        out.put("alertId", alert.getId().toString());
        out.put("alertType", alert.getAlertType());
        out.put("previousGrade", alert.getPreviousGrade());
        out.put("currentGrade", alert.getCurrentGrade());
        out.put("previousScore", alert.getPreviousScore());
        out.put("currentScore", alert.getCurrentScore());
        out.put("detail", alert.getDetail());
        out.put("status", alert.getStatus());
        out.put("generatedAt", Instant.now().toString());
        out.put("cue", CUE);
        return out;
    }

    private EuAlertCapsuleLinkEntity persistLink(UUID tenantId, UUID alertId, UUID capsuleId,
                                                  String remoteId, String status, String detail) {
        EuAlertCapsuleLinkEntity link = new EuAlertCapsuleLinkEntity();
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

    private static String linkDetail(EuComplianceAlertEntity alert, String capsuleType) {
        return "alert=" + alert.getAlertType()
                + " grade " + alert.getPreviousGrade() + "→" + alert.getCurrentGrade()
                + " capsuleType=" + capsuleType;
    }

    private List<EuAlertCapsuleLinkEntity> linksFor(UUID tenantId) {
        return tenantId == null
                ? linkRepository.findAllByOrderByCreatedAtDesc()
                : linkRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int linksCreated, int sealed,
                           String detail, String actor) {
        EuAlertCapsuleSyncRunEntity run = new EuAlertCapsuleSyncRunEntity();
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
        List<EuAlertCapsuleSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuAlertCapsuleSyncRunEntity r : runs) {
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

    private EuComplianceAlertService requireAlertService() {
        EuComplianceAlertService svc = alertServiceProvider.getIfAvailable();
        if (svc == null) {
            throw new IllegalStateException("EuComplianceAlertService unavailable");
        }
        return svc;
    }

    private static Map<String, Object> linkView(EuAlertCapsuleLinkEntity l) {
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

    private static Map<String, Object> runView(EuAlertCapsuleSyncRunEntity r) {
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
