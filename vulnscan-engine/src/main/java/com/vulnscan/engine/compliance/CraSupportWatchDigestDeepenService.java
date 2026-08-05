package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.CraSupportWatchDigestRunEntity;
import com.vulnscan.core.repository.CraSupportWatchDigestRunRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.notify.NotificationChannelService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 157 — CRA support-watch digest deepen lite.
 * Bridges Wave 147 watches into Wave 34 digest schedule cue + continuous EU hook evaluate.
 * Not full lifecycle PLM SaaS / not manufacturer ERP.
 */
@Service
public class CraSupportWatchDigestDeepenService {

    public static final String CUE =
            "CRA support-watch digest deepen lite — Wave 34 schedule cue + continuous EU evaluate hook";

    public static final String DIGEST_EVENT = "digest.cra-support-watch";

    private final CraSupportWatchDigestRunRepository digestRunRepository;
    private final AuditService auditService;
    private final ObjectProvider<CraSupportPeriodWatchService> watchServiceProvider;
    private final ObjectProvider<NotificationChannelService> notificationChannelServiceProvider;

    public CraSupportWatchDigestDeepenService(CraSupportWatchDigestRunRepository digestRunRepository,
                                              AuditService auditService,
                                              ObjectProvider<CraSupportPeriodWatchService> watchServiceProvider,
                                              ObjectProvider<NotificationChannelService> notificationChannelServiceProvider) {
        this.digestRunRepository = digestRunRepository;
        this.auditService = auditService;
        this.watchServiceProvider = watchServiceProvider;
        this.notificationChannelServiceProvider = notificationChannelServiceProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CraSupportWatchDigestRunEntity> runs = runsFor(tenantId);
        int totalSent = 0;
        for (CraSupportWatchDigestRunEntity r : runs) {
            totalSent += r.getDigestSent();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("digestRuns", runs.size());
        out.put("totalDigestSent", totalSent);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("scheduleEvent", DIGEST_EVENT);
        out.put("wave", 157);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        CraSupportPeriodWatchService watchSvc = watchServiceProvider.getIfAvailable();
        Map<String, Object> watchReady = watchSvc != null
                ? watchSvc.readiness(tenantId) : Map.of("openWatches", 0);
        NotificationChannelService notify = notificationChannelServiceProvider.getIfAvailable();
        List<String> gaps = new ArrayList<>();
        if (notify == null) {
            gaps.add("NotificationChannelService unavailable — digest will be planned payload only");
        }
        if (intVal(watchReady.get("openWatches")) == 0) {
            gaps.add("No open support watches — run evaluate or sync first");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("openWatches", watchReady.get("openWatches"));
        out.put("notificationChannelsAvailable", notify != null);
        out.put("canScheduleDigest", watchSvc != null);
        out.put("scheduleEvent", DIGEST_EVENT);
        out.put("gaps", gaps);
        out.put("wave", 157);
        out.put("cue", CUE);
        return out;
    }

    /** Admin: evaluate watches then fan-out digest (dryRun default false for deepen). */
    @Transactional
    public Map<String, Object> evaluateAndDigest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = flag(body, "forceSeed", true);
        String scheduleKind = body == null || body.get("scheduleKind") == null
                ? "manual" : String.valueOf(body.get("scheduleKind"));

        CraSupportPeriodWatchService watchSvc = requireWatchService();
        Map<String, Object> evalResult = watchSvc.evaluate(
                Map.of("forceSeed", forceSeed, "dryRun", dryRun), tenantId, actor);

        Map<String, Object> digestBody = new LinkedHashMap<>();
        if (body != null) digestBody.putAll(body);
        digestBody.put("dryRun", dryRun);
        digestBody.put("scheduleKind", scheduleKind);
        Map<String, Object> digestResult = fanOutDigest(tenantId, actor, digestBody, scheduleKind, dryRun);

        int watchesCreated = intVal(evalResult.get("watchesCreated"));
        int openCount = intVal(digestResult.get("openCount"));
        int sent = intVal(digestResult.get("sent"));

        if (!dryRun) {
            recordRun(tenantId, "evaluate-digest", false, openCount, watchesCreated, sent,
                    scheduleKind, "eval=" + watchesCreated + " sent=" + sent, actor);
            auditService.record("CRA_SUPPORT_WATCH_DIGEST_DEEPEN", actor, "CraSupportWatchDigestRun", null,
                    "open=" + openCount + " sent=" + sent + " kind=" + scheduleKind, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("scheduleKind", scheduleKind);
        out.put("evaluate", Map.of(
                "watchesCreated", watchesCreated,
                "productsScanned", evalResult.getOrDefault("productsScanned", 0)));
        out.put("digest", digestResult);
        out.put("wave", 157);
        out.put("cue", dryRun ? "Dry-run — set dryRun:false to evaluate + fan-out digest" : CUE);
        return out;
    }

    /** Wave 34 schedule hook — called from ContinuousDigestService. */
    @Transactional
    public Map<String, Object> scheduleDigestCue(String kind, UUID tenantId, String actor) {
        Map<String, Object> body = Map.of("dryRun", false, "scheduleKind", kind == null ? "daily" : kind);
        CraSupportPeriodWatchService watchSvc = watchServiceProvider.getIfAvailable();
        if (watchSvc != null) {
            watchSvc.evaluate(Map.of("dryRun", false, "forceSeed", false), tenantId, actor);
        }
        Map<String, Object> digestResult = fanOutDigest(tenantId, actor, body,
                kind == null ? "daily" : kind, false);
        int openCount = intVal(digestResult.get("openCount"));
        int sent = intVal(digestResult.get("sent"));
        recordRun(tenantId, "schedule-" + kind, false, openCount, 0, sent,
                kind, "schedule cue " + DIGEST_EVENT, actor);
        Map<String, Object> out = new LinkedHashMap<>(digestResult);
        out.put("scheduleKind", kind);
        out.put("wave", 157);
        out.put("cue", CUE);
        return out;
    }

    /** Continuous EU hook — evaluate only (digest optional via includeDigest flag). */
    @Transactional
    public Map<String, Object> continuousHook(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean includeDigest = flag(body, "includeDigest", true);

        CraSupportPeriodWatchService watchSvc = watchServiceProvider.getIfAvailable();
        Map<String, Object> evalResult = watchSvc == null
                ? Map.of("skipped", true)
                : watchSvc.evaluate(Map.of("dryRun", dryRun, "forceSeed", false), tenantId, actor);

        Map<String, Object> digestResult = Map.of("skipped", true);
        if (includeDigest && !dryRun && watchSvc != null) {
            digestResult = fanOutDigest(tenantId, actor,
                    Map.of("dryRun", false, "scheduleKind", "eu-continuous"),
                    "eu-continuous", false);
            recordRun(tenantId, "eu-continuous", false,
                    intVal(digestResult.get("openCount")),
                    intVal(evalResult.get("watchesCreated")),
                    intVal(digestResult.get("sent")),
                    "eu-continuous", "continuous EU hook", actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evaluate", evalResult);
        out.put("digest", digestResult);
        out.put("wave", 157);
        out.put("cue", CUE);
        return out;
    }

    private Map<String, Object> fanOutDigest(UUID tenantId, String actor,
                                             Map<String, Object> body, String scheduleKind,
                                             boolean dryRun) {
        CraSupportPeriodWatchService watchSvc = requireWatchService();
        Map<String, Object> digest = watchSvc.digest(body, tenantId, actor);
        int openCount = intVal(digest.get("openCount"));

        NotificationChannelService notify = notificationChannelServiceProvider.getIfAvailable();
        int sent = 0;
        if (!dryRun && notify != null && digest.get("digest") instanceof Map<?, ?> payload) {
            @SuppressWarnings("unchecked")
            Map<String, Object> digestPayload = new LinkedHashMap<>((Map<String, Object>) payload);
            digestPayload.put("scheduleKind", scheduleKind);
            digestPayload.put("wave", 157);
            Map<String, Object> fanOut = notify.fanOut(DIGEST_EVENT, digestPayload);
            sent = intVal(fanOut.get("sent"));
        }

        Map<String, Object> out = new LinkedHashMap<>(digest);
        out.put("scheduleKind", scheduleKind);
        out.put("scheduleEvent", DIGEST_EVENT);
        out.put("sent", sent);
        return out;
    }

    private CraSupportPeriodWatchService requireWatchService() {
        CraSupportPeriodWatchService svc = watchServiceProvider.getIfAvailable();
        if (svc == null) {
            throw new IllegalStateException("CraSupportPeriodWatchService unavailable");
        }
        return svc;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int openWatches,
                           int watchesEvaluated, int digestSent, String scheduleKind,
                           String detail, String actor) {
        CraSupportWatchDigestRunEntity run = new CraSupportWatchDigestRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setOpenWatches(openWatches);
        run.setWatchesEvaluated(watchesEvaluated);
        run.setDigestSent(digestSent);
        run.setScheduleKind(scheduleKind);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        digestRunRepository.save(run);
    }

    private List<CraSupportWatchDigestRunEntity> runsFor(UUID tenantId) {
        return tenantId == null
                ? digestRunRepository.findAllByOrderByCreatedAtDesc()
                : digestRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (CraSupportWatchDigestRunEntity r : runsFor(tenantId)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("openWatches", r.getOpenWatches());
            m.put("digestSent", r.getDigestSent());
            m.put("scheduleKind", r.getScheduleKind());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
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
