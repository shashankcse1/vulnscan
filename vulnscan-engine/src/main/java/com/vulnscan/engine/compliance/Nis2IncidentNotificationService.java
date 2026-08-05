package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.Nis2IncidentEntity;
import com.vulnscan.core.entity.Nis2IncidentEventEntity;
import com.vulnscan.core.entity.Nis2SyncRunEntity;
import com.vulnscan.core.repository.CvdCaseRepository;
import com.vulnscan.core.repository.Nis2IncidentEventRepository;
import com.vulnscan.core.repository.Nis2IncidentRepository;
import com.vulnscan.core.repository.Nis2SyncRunEntityRepository;
import com.vulnscan.engine.audit.AuditService;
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
import java.util.Set;
import java.util.UUID;

/**
 * Wave 138 — NIS2 Art.23 incident notification workflow lite.
 * Early-warning / notification / final-report cues (complements CRA CVD Wave 133).
 * Not national CSIRT portal SaaS / not full IR platform / not ServiceNow SecOps.
 */
@Service
public class Nis2IncidentNotificationService {

    public static final String CUE =
            "NIS2 incident notification lite — not national CSIRT portal SaaS / not full IR platform / not ServiceNow SecOps";

    private static final Duration EARLY_WARNING_SLA = Duration.ofHours(24);
    private static final Duration NOTIFICATION_SLA = Duration.ofHours(72);
    private static final Duration FINAL_REPORT_SLA = Duration.ofDays(30);

    private static final Set<String> OPEN_STATUSES = Set.of(
            "DETECTED", "EARLY_WARNING", "NOTIFICATION", "FINAL_REPORT");
    private static final Set<String> TERMINAL_STATUSES = Set.of("CLOSED");

    private static final Map<String, Set<String>> TRANSITIONS = Map.of(
            "DETECTED", Set.of("EARLY_WARNING"),
            "EARLY_WARNING", Set.of("NOTIFICATION"),
            "NOTIFICATION", Set.of("FINAL_REPORT"),
            "FINAL_REPORT", Set.of("CLOSED"),
            "CLOSED", Set.of());

    private final Nis2IncidentRepository incidentRepository;
    private final Nis2IncidentEventRepository eventRepository;
    private final Nis2SyncRunEntityRepository syncRunRepository;
    private final CvdCaseRepository cvdCaseRepository;
    private final CvdDisclosureService cvdDisclosureService;
    private final AuditService auditService;

    public Nis2IncidentNotificationService(Nis2IncidentRepository incidentRepository,
                                           Nis2IncidentEventRepository eventRepository,
                                           Nis2SyncRunEntityRepository syncRunRepository,
                                           @Autowired(required = false) CvdCaseRepository cvdCaseRepository,
                                           @Autowired(required = false) CvdDisclosureService cvdDisclosureService,
                                           AuditService auditService) {
        this.incidentRepository = incidentRepository;
        this.eventRepository = eventRepository;
        this.syncRunRepository = syncRunRepository;
        this.cvdCaseRepository = cvdCaseRepository;
        this.cvdDisclosureService = cvdDisclosureService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listIncidents(UUID tenantId, String q, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        Instant now = Instant.now();
        List<Map<String, Object>> items = new ArrayList<>();
        for (Nis2IncidentEntity i : incidentsFor(tenantId)) {
            if (st != null && !st.equals(i.getStatus())) continue;
            if (needle != null) {
                String hay = (i.getTitle() + " " + i.getRemoteId() + " "
                        + nullToEmpty(i.getSeverity()) + " " + nullToEmpty(i.getEntityType()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(incidentView(i, now));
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
        Instant now = Instant.now();
        List<Nis2IncidentEntity> all = incidentsFor(tenantId);
        int open = 0, closed = 0;
        int overdueEarlyWarning = 0, overdueNotification = 0, overdueFinalReport = 0;
        for (Nis2IncidentEntity i : all) {
            if ("CLOSED".equals(i.getStatus())) {
                closed++;
            } else {
                open++;
                if (isEarlyWarningOverdue(i, now)) overdueEarlyWarning++;
                if (isNotificationOverdue(i, now)) overdueNotification++;
                if (isFinalReportOverdue(i, now)) overdueFinalReport++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("open", open);
        out.put("closed", closed);
        out.put("overdueEarlyWarning", overdueEarlyWarning);
        out.put("overdueNotification", overdueNotification);
        out.put("overdueFinalReport", overdueFinalReport);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 138);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncIncidents(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 10;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }

        List<Map<String, Object>> seeds = seedIncidents(limit);
        String mode = forceSeed ? "incidents-forceSeed" : "incidents-seed";
        List<Map<String, Object>> upserted = new ArrayList<>();

        if (!dryRun) {
            for (Map<String, Object> s : seeds) {
                Nis2IncidentEntity entity = upsertIncident(tenantId, s, "SEED", actor);
                upserted.add(incidentView(entity, Instant.now()));
            }
            recordRun(tenantId, mode, false, upserted.size(), 0,
                    "seeded=" + upserted.size(), actor);
            auditService.record("NIS2_SYNC", actor, "Nis2Incident", null,
                    "upserted=" + upserted.size() + " mode=" + mode, tenantId);
        } else {
            for (Map<String, Object> s : seeds) {
                upserted.add(seedPreview(s));
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("upserted", upserted.size());
        out.put("items", upserted);
        out.put("cue", dryRun ? "Would seed " + upserted.size() + " lab NIS2 incidents" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> createIncident(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null || body.get("title") == null) {
            throw new IllegalArgumentException("title is required");
        }
        String title = String.valueOf(body.get("title")).trim();
        if (title.isBlank()) throw new IllegalArgumentException("title is required");

        String severity = body.get("severity") == null ? "HIGH"
                : String.valueOf(body.get("severity")).trim().toUpperCase(Locale.ROOT);
        String entityType = body.get("entityType") == null ? "ESSENTIAL"
                : String.valueOf(body.get("entityType")).trim().toUpperCase(Locale.ROOT);
        UUID relatedCvdCaseId = parseUuid(body, "relatedCvdCaseId");

        Instant now = Instant.now();
        Nis2IncidentEntity entity = new Nis2IncidentEntity();
        entity.setId(UUID.randomUUID());
        entity.setTenantId(tenantId);
        entity.setRemoteId("nis2-manual-" + now.toEpochMilli());
        entity.setTitle(title);
        entity.setSeverity(severity);
        entity.setStatus("DETECTED");
        entity.setEntityType(entityType);
        entity.setImpactSummary(body.get("impactSummary") == null
                ? null : String.valueOf(body.get("impactSummary")));
        entity.setEarlyWarningDueAt(now.plus(EARLY_WARNING_SLA));
        entity.setNotificationDueAt(now.plus(NOTIFICATION_SLA));
        entity.setFinalReportDueAt(now.plus(FINAL_REPORT_SLA));
        entity.setRelatedCvdCaseId(relatedCvdCaseId);
        entity.setSource("MANUAL");
        entity.setCreatedAt(now);
        entity.setUpdatedAt(now);
        incidentRepository.save(entity);

        appendEvent(entity.getId(), "DETECTED", "Incident opened (manual)", actor);

        auditService.record("NIS2_CREATE", actor, "Nis2Incident", entity.getId().toString(),
                "severity=" + severity + " entityType=" + entityType, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("created", true);
        out.put("incident", incidentView(entity, now));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> transitionIncident(UUID id, Map<String, Object> body,
                                                  UUID tenantId, String actor) {
        if (body == null || body.get("toStatus") == null) {
            throw new IllegalArgumentException("toStatus is required");
        }
        boolean dryRun = body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String toStatus = String.valueOf(body.get("toStatus")).trim().toUpperCase(Locale.ROOT);
        String note = body.get("note") == null ? null : String.valueOf(body.get("note")).trim();

        Nis2IncidentEntity entity = requireIncident(id, tenantId);
        String fromStatus = entity.getStatus();
        validateTransition(fromStatus, toStatus);

        Instant now = Instant.now();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", entity.getId().toString());
        out.put("fromStatus", fromStatus);
        out.put("toStatus", toStatus);
        out.put("dryRun", dryRun);

        if (dryRun) {
            out.put("wouldTransition", true);
            out.put("cue", "Would transition " + fromStatus + " → " + toStatus);
            return out;
        }

        entity.setStatus(toStatus);
        entity.setUpdatedAt(now);
        if ("EARLY_WARNING".equals(toStatus)) {
            entity.setEarlyWarningSentAt(now);
        } else if ("NOTIFICATION".equals(toStatus)) {
            entity.setNotificationSentAt(now);
        } else if ("FINAL_REPORT".equals(toStatus)) {
            entity.setFinalReportSentAt(now);
        }
        incidentRepository.save(entity);

        String detail = note == null || note.isBlank()
                ? "Transition " + fromStatus + " → " + toStatus
                : note;
        appendEvent(entity.getId(), "STATUS_" + toStatus, detail, actor);

        auditService.record("NIS2_TRANSITION", actor, "Nis2Incident", entity.getId().toString(),
                fromStatus + "->" + toStatus, tenantId);

        out.put("transitioned", true);
        out.put("incident", incidentView(entity, now));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> evaluateSla(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Instant now = Instant.now();
        List<Nis2IncidentEntity> incidents = incidentsFor(tenantId);

        int earlyWarningOverdue = 0, notificationOverdue = 0, finalReportOverdue = 0;
        int eventsAdded = 0;
        List<Map<String, Object>> cues = new ArrayList<>();

        for (Nis2IncidentEntity i : incidents) {
            if (TERMINAL_STATUSES.contains(i.getStatus())) continue;

            if (isEarlyWarningOverdue(i, now)) {
                earlyWarningOverdue++;
                cues.add(overdueCue(i, "EARLY_WARNING_OVERDUE", now));
                if (!dryRun) {
                    eventsAdded += maybeAppendSlaEvent(i.getId(), "SLA_EARLY_WARNING_OVERDUE",
                            "Early-warning SLA breached (24h Art.23 cue)", actor, now);
                }
            }
            if (isNotificationOverdue(i, now)) {
                notificationOverdue++;
                cues.add(overdueCue(i, "NOTIFICATION_OVERDUE", now));
                if (!dryRun) {
                    eventsAdded += maybeAppendSlaEvent(i.getId(), "SLA_NOTIFICATION_OVERDUE",
                            "Incident notification SLA breached (72h Art.23 cue)", actor, now);
                }
            }
            if (isFinalReportOverdue(i, now)) {
                finalReportOverdue++;
                cues.add(overdueCue(i, "FINAL_REPORT_OVERDUE", now));
                if (!dryRun) {
                    eventsAdded += maybeAppendSlaEvent(i.getId(), "SLA_FINAL_REPORT_OVERDUE",
                            "Final report SLA breached (~30d Art.23 cue)", actor, now);
                }
            }
        }

        if (!dryRun) {
            recordRun(tenantId, "evaluate-sla", false, 0, incidents.size(),
                    "earlyWarningOverdue=" + earlyWarningOverdue
                            + " notificationOverdue=" + notificationOverdue
                            + " finalReportOverdue=" + finalReportOverdue
                            + " events=" + eventsAdded, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("evaluated", incidents.size());
        out.put("earlyWarningOverdue", earlyWarningOverdue);
        out.put("notificationOverdue", notificationOverdue);
        out.put("finalReportOverdue", finalReportOverdue);
        out.put("eventsAdded", eventsAdded);
        out.put("cues", cues);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> timeline(UUID id, UUID tenantId) {
        Nis2IncidentEntity entity = requireIncident(id, tenantId);
        List<Map<String, Object>> events = new ArrayList<>();
        for (Nis2IncidentEventEntity e : eventRepository.findByIncidentIdOrderByCreatedAtAsc(entity.getId())) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", e.getId().toString());
            m.put("eventType", e.getEventType());
            m.put("detail", e.getDetail());
            m.put("actor", e.getActor());
            m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
            events.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("incidentId", entity.getId().toString());
        out.put("status", entity.getStatus());
        out.put("events", events);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> policy() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("framework", "EU NIS2 Art.23");
        out.put("earlyWarningHours", 24);
        out.put("notificationHours", 72);
        out.put("finalReportDays", 30);
        out.put("earlyWarningSla", "Early warning within 24 hours of becoming aware (lab cue — not legal advice)");
        out.put("notificationSla", "Incident notification within 72 hours of becoming aware (lab cue — not legal advice)");
        out.put("finalReportSla", "Final report within ~1 month (lab cue — not legal advice)");
        out.put("statusFlow", List.of("DETECTED", "EARLY_WARNING", "NOTIFICATION", "FINAL_REPORT", "CLOSED"));
        out.put("entityTypes", List.of("ESSENTIAL", "IMPORTANT", "OTHER"));
        out.put("cvdLink", "Optional relatedCvdCaseId link to Wave 133 CRA CVD cases");
        out.put("wave", 138);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> sync = syncIncidents(
                Map.of("forceSeed", forceSeed, "dryRun", dryRun), tenantId, actor);
        Map<String, Object> sla = evaluateSla(Map.of("dryRun", dryRun), tenantId, actor);

        if (!dryRun) {
            recordRun(tenantId, "pull-mapped", false,
                    sync.get("upserted") instanceof Number n ? n.intValue() : 0,
                    sla.get("evaluated") instanceof Number e ? e.intValue() : 0,
                    "pull-mapped complete", actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sync", sync);
        out.put("sla", sla);
        out.put("readiness", dryRun ? Map.of("cue", "dry-run — evaluate after commit") : readiness(tenantId));
        out.put("euComplianceCue", Map.of(
                "available", true,
                "cue", "Roll into Wave 135 GET /compliance/eu/readiness (NIS2 module) — avoid circular inject"));
        out.put("cue", dryRun
                ? "Would seed incidents + evaluate SLA"
                : "NIS2 pull-mapped complete (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        Instant now = Instant.now();
        List<Nis2IncidentEntity> all = incidentsFor(tenantId);
        int open = 0, withinSla = 0;
        List<Map<String, Object>> gaps = new ArrayList<>();

        for (Nis2IncidentEntity i : all) {
            if (TERMINAL_STATUSES.contains(i.getStatus())) continue;
            if (!OPEN_STATUSES.contains(i.getStatus())) continue;
            open++;
            boolean ewOd = isEarlyWarningOverdue(i, now);
            boolean nOd = isNotificationOverdue(i, now);
            boolean frOd = isFinalReportOverdue(i, now);
            if (!ewOd && !nOd && !frOd) {
                withinSla++;
            } else {
                String kind = ewOd ? "EARLY_WARNING_OVERDUE"
                        : nOd ? "NOTIFICATION_OVERDUE" : "FINAL_REPORT_OVERDUE";
                Map<String, Object> gap = overdueCue(i, kind, now);
                if (ewOd && nOd) gap.put("multipleOverdue", true);
                gaps.add(gap);
            }
        }

        double score = open == 0 ? 100.0 : Math.round(100.0 * withinSla / open * 10.0) / 10.0;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("openIncidents", open);
        out.put("withinSla", withinSla);
        out.put("gaps", gaps);
        out.put("gapsCount", gaps.size());
        out.put("policy", Map.of(
                "earlyWarningHours", 24,
                "notificationHours", 72,
                "finalReportDays", 30));
        out.put("cvdAvailable", cvdDisclosureService != null);
        out.put("wave", 138);
        out.put("cue", CUE);
        return out;
    }

    // --- helpers ---

    private Nis2IncidentEntity upsertIncident(UUID tenantId, Map<String, Object> seed,
                                                String source, String actor) {
        String remoteId = String.valueOf(seed.get("remoteId"));
        Nis2IncidentEntity e = (tenantId == null
                ? incidentRepository.findByRemoteId(remoteId)
                : incidentRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .or(() -> incidentRepository.findByRemoteId(remoteId))
                .orElseGet(Nis2IncidentEntity::new);

        boolean created = e.getId() == null;
        if (created) {
            e.setId(UUID.randomUUID());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setTitle(String.valueOf(seed.get("title")));
        e.setSeverity(seed.get("severity") == null ? "HIGH" : String.valueOf(seed.get("severity")));
        e.setStatus(String.valueOf(seed.get("status")));
        e.setEntityType(seed.get("entityType") == null ? "ESSENTIAL" : String.valueOf(seed.get("entityType")));
        e.setImpactSummary(seed.get("impactSummary") == null ? null : String.valueOf(seed.get("impactSummary")));

        Instant detected = seed.get("detectedAt") instanceof Instant i ? i : Instant.now();
        if (created) {
            e.setCreatedAt(detected);
        }
        e.setEarlyWarningDueAt(seed.get("earlyWarningDueAt") instanceof Instant ew
                ? ew : detected.plus(EARLY_WARNING_SLA));
        e.setNotificationDueAt(seed.get("notificationDueAt") instanceof Instant nd
                ? nd : detected.plus(NOTIFICATION_SLA));
        e.setFinalReportDueAt(seed.get("finalReportDueAt") instanceof Instant fr
                ? fr : detected.plus(FINAL_REPORT_SLA));

        if (seed.get("earlyWarningSentAt") instanceof Instant ews) {
            e.setEarlyWarningSentAt(ews);
        }
        if (seed.get("notificationSentAt") instanceof Instant ns) {
            e.setNotificationSentAt(ns);
        }
        if (seed.get("finalReportSentAt") instanceof Instant frs) {
            e.setFinalReportSentAt(frs);
        }

        if (seed.get("relatedCvdRemoteId") != null && cvdCaseRepository != null) {
            String cvdRemote = String.valueOf(seed.get("relatedCvdRemoteId"));
            cvdCaseRepository.findByTenantIdAndRemoteId(tenantId, cvdRemote)
                    .or(() -> cvdCaseRepository.findByRemoteId(cvdRemote))
                    .ifPresent(c -> e.setRelatedCvdCaseId(c.getId()));
        } else if (seed.get("relatedCvdCaseId") instanceof UUID cid) {
            e.setRelatedCvdCaseId(cid);
        }

        e.setSource(source);
        e.setUpdatedAt(Instant.now());
        incidentRepository.save(e);

        if (created) {
            appendEvent(e.getId(), "DETECTED",
                    "Lab incident seeded — " + e.getEntityType(), actor);
            if (!"DETECTED".equals(e.getStatus())) {
                appendEvent(e.getId(), "STATUS_" + e.getStatus(),
                        "Seeded at status " + e.getStatus(), "seed");
            }
        }
        return e;
    }

    private List<Map<String, Object>> seedIncidents(int limit) {
        Instant now = Instant.now();
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(seedEntry("nis2-lab-ransomware-001",
                "Ransomware on payment cluster (lab)",
                "CRITICAL", "DETECTED", "ESSENTIAL",
                now.minus(Duration.ofHours(30)),
                now.minus(Duration.ofHours(6)),
                now.plus(Duration.ofHours(42)),
                now.plus(Duration.ofDays(29)),
                null, null, null,
                "Critical encryption event affecting payment processing (lab)"));
        out.add(seedEntry("nis2-lab-ddos-002",
                "DDoS against customer portal (lab)",
                "HIGH", "EARLY_WARNING", "IMPORTANT",
                now.minus(Duration.ofHours(50)),
                now.minus(Duration.ofHours(26)),
                now.minus(Duration.ofHours(2)),
                now.plus(Duration.ofDays(28)),
                now.minus(Duration.ofHours(20)), null, null,
                "Sustained volumetric attack on edge gateway (lab)"));
        out.add(seedEntry("nis2-lab-data-leak-003",
                "Sensitive data exfiltration cue (lab)",
                "HIGH", "NOTIFICATION", "ESSENTIAL",
                now.minus(Duration.ofDays(5)),
                now.minus(Duration.ofDays(4)),
                now.minus(Duration.ofDays(2)),
                now.plus(Duration.ofDays(25)),
                now.minus(Duration.ofDays(4)),
                now.minus(Duration.ofDays(2)), null,
                "Unusual outbound transfer from CRM subnet (lab)"));
        out.add(seedEntry("nis2-lab-supply-chain-004",
                "Supply-chain compromise indicator (lab)",
                "MEDIUM", "DETECTED", "OTHER",
                now.minus(Duration.ofHours(6)),
                now.plus(Duration.ofHours(18)),
                now.plus(Duration.ofHours(66)),
                now.plus(Duration.ofDays(29)),
                null, null, null,
                "Suspicious dependency update in build pipeline (lab)"));
        return out.subList(0, Math.min(limit, out.size()));
    }

    private Map<String, Object> seedEntry(String remoteId, String title, String severity,
                                          String status, String entityType, Instant detectedAt,
                                          Instant earlyWarningDueAt, Instant notificationDueAt,
                                          Instant finalReportDueAt,
                                          Instant earlyWarningSentAt, Instant notificationSentAt,
                                          Instant finalReportSentAt, String impactSummary) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", remoteId);
        m.put("title", title);
        m.put("severity", severity);
        m.put("status", status);
        m.put("entityType", entityType);
        m.put("detectedAt", detectedAt);
        m.put("earlyWarningDueAt", earlyWarningDueAt);
        m.put("notificationDueAt", notificationDueAt);
        m.put("finalReportDueAt", finalReportDueAt);
        if (earlyWarningSentAt != null) m.put("earlyWarningSentAt", earlyWarningSentAt);
        if (notificationSentAt != null) m.put("notificationSentAt", notificationSentAt);
        if (finalReportSentAt != null) m.put("finalReportSentAt", finalReportSentAt);
        m.put("impactSummary", impactSummary);
        m.put("relatedCvdRemoteId", "cvd-lab-email-openssl-001");
        return m;
    }

    private Map<String, Object> seedPreview(Map<String, Object> seed) {
        Map<String, Object> m = new LinkedHashMap<>(seed);
        m.put("remoteId", seed.get("remoteId"));
        m.put("status", seed.get("status"));
        return m;
    }

    private Nis2IncidentEntity requireIncident(UUID id, UUID tenantId) {
        Nis2IncidentEntity entity = incidentRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Incident not found"));
        if (tenantId != null && entity.getTenantId() != null && !tenantId.equals(entity.getTenantId())) {
            throw new IllegalArgumentException("Incident not found");
        }
        return entity;
    }

    private void validateTransition(String from, String to) {
        Set<String> allowed = TRANSITIONS.getOrDefault(from, Set.of());
        if (!allowed.contains(to)) {
            throw new IllegalArgumentException("Invalid transition " + from + " → " + to);
        }
    }

    private void appendEvent(UUID incidentId, String eventType, String detail, String actor) {
        Nis2IncidentEventEntity e = new Nis2IncidentEventEntity();
        e.setId(UUID.randomUUID());
        e.setIncidentId(incidentId);
        e.setEventType(eventType);
        e.setDetail(detail);
        e.setActor(actor);
        e.setCreatedAt(Instant.now());
        eventRepository.save(e);
    }

    private int maybeAppendSlaEvent(UUID incidentId, String eventType, String detail,
                                    String actor, Instant now) {
        List<Nis2IncidentEventEntity> recent = eventRepository.findByIncidentIdOrderByCreatedAtDesc(incidentId);
        for (Nis2IncidentEventEntity e : recent) {
            if (eventType.equals(e.getEventType())
                    && e.getCreatedAt() != null
                    && e.getCreatedAt().isAfter(now.minus(Duration.ofHours(1)))) {
                return 0;
            }
        }
        appendEvent(incidentId, eventType, detail, actor);
        return 1;
    }

    private boolean isEarlyWarningOverdue(Nis2IncidentEntity i, Instant now) {
        if (i.getEarlyWarningSentAt() != null) return false;
        return i.getEarlyWarningDueAt() != null && now.isAfter(i.getEarlyWarningDueAt());
    }

    private boolean isNotificationOverdue(Nis2IncidentEntity i, Instant now) {
        if (i.getNotificationSentAt() != null) return false;
        return i.getNotificationDueAt() != null && now.isAfter(i.getNotificationDueAt());
    }

    private boolean isFinalReportOverdue(Nis2IncidentEntity i, Instant now) {
        if (i.getFinalReportSentAt() != null) return false;
        return i.getFinalReportDueAt() != null && now.isAfter(i.getFinalReportDueAt());
    }

    private Map<String, Object> overdueCue(Nis2IncidentEntity i, String kind, Instant now) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("incidentId", i.getId().toString());
        m.put("remoteId", i.getRemoteId());
        m.put("title", i.getTitle());
        m.put("status", i.getStatus());
        m.put("severity", i.getSeverity());
        m.put("entityType", i.getEntityType());
        m.put("kind", kind);
        m.put("earlyWarningDueAt", i.getEarlyWarningDueAt() == null ? null : i.getEarlyWarningDueAt().toString());
        m.put("notificationDueAt", i.getNotificationDueAt() == null ? null : i.getNotificationDueAt().toString());
        m.put("finalReportDueAt", i.getFinalReportDueAt() == null ? null : i.getFinalReportDueAt().toString());
        Instant due = switch (kind) {
            case "EARLY_WARNING_OVERDUE" -> i.getEarlyWarningDueAt();
            case "NOTIFICATION_OVERDUE" -> i.getNotificationDueAt();
            default -> i.getFinalReportDueAt();
        };
        m.put("overdueHours", due != null ? Duration.between(due, now).toHours() : 0);
        if (i.getRelatedCvdCaseId() != null) {
            m.put("relatedCvdCaseId", i.getRelatedCvdCaseId().toString());
        }
        return m;
    }

    private Map<String, Object> incidentView(Nis2IncidentEntity i, Instant now) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", i.getId().toString());
        m.put("remoteId", i.getRemoteId());
        m.put("title", i.getTitle());
        m.put("severity", i.getSeverity());
        m.put("status", i.getStatus());
        m.put("entityType", i.getEntityType());
        m.put("impactSummary", i.getImpactSummary());
        m.put("detectedAt", i.getCreatedAt() == null ? null : i.getCreatedAt().toString());
        m.put("earlyWarningDueAt", i.getEarlyWarningDueAt() == null ? null : i.getEarlyWarningDueAt().toString());
        m.put("notificationDueAt", i.getNotificationDueAt() == null ? null : i.getNotificationDueAt().toString());
        m.put("finalReportDueAt", i.getFinalReportDueAt() == null ? null : i.getFinalReportDueAt().toString());
        m.put("earlyWarningSentAt", i.getEarlyWarningSentAt() == null ? null : i.getEarlyWarningSentAt().toString());
        m.put("notificationSentAt", i.getNotificationSentAt() == null ? null : i.getNotificationSentAt().toString());
        m.put("finalReportSentAt", i.getFinalReportSentAt() == null ? null : i.getFinalReportSentAt().toString());
        m.put("relatedCvdCaseId", i.getRelatedCvdCaseId() == null ? null : i.getRelatedCvdCaseId().toString());
        m.put("source", i.getSource());
        m.put("earlyWarningOverdue", isEarlyWarningOverdue(i, now));
        m.put("notificationOverdue", isNotificationOverdue(i, now));
        m.put("finalReportOverdue", isFinalReportOverdue(i, now));
        m.put("createdAt", i.getCreatedAt() == null ? null : i.getCreatedAt().toString());
        return m;
    }

    private List<Nis2IncidentEntity> incidentsFor(UUID tenantId) {
        if (tenantId == null) return incidentRepository.findAllByOrderByCreatedAtDesc();
        List<Nis2IncidentEntity> t = incidentRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return incidentRepository.findAllByOrderByCreatedAtDesc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<Nis2SyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (Nis2SyncRunEntity r : runs) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("evaluated", r.getEvaluated());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun,
                           int upserted, int evaluated, String detail, String actor) {
        Nis2SyncRunEntity r = new Nis2SyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setEvaluated(evaluated);
        r.setDetail(detail);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private UUID parseUuid(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        try {
            return UUID.fromString(String.valueOf(body.get(key)));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
