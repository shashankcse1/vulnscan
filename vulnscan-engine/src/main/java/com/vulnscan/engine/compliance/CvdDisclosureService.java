package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CvdCaseEntity;
import com.vulnscan.core.entity.CvdCaseEventEntity;
import com.vulnscan.core.entity.CvdSyncRunEntity;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CvdCaseEventRepository;
import com.vulnscan.core.repository.CvdCaseRepository;
import com.vulnscan.core.repository.CvdSyncRunEntityRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.annotation.Autowired;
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
 * Wave 133 — CRA coordinated vulnerability disclosure (CVD) workflow lite.
 * Art.11/14 handling cues after evidence (127) + CSAF (131) — not ENISA/CSIRT
 * case-management SaaS / not full bug-bounty platform / not Transparenz clone.
 */
@Service
public class CvdDisclosureService {

    public static final String CUE =
            "CRA CVD disclosure lite — not ENISA/CSIRT case-management SaaS / not full bug-bounty platform / not Transparenz clone";

    private static final Duration TRIAGE_SLA = Duration.ofHours(24);
    private static final Duration FIX_SLA_CRITICAL = Duration.ofHours(72);

    private static final Set<String> OPEN_STATUSES = Set.of(
            "RECEIVED", "TRIAGED", "FIXING", "FIXED");
    private static final Set<String> TERMINAL_STATUSES = Set.of("DISCLOSED", "WITHDRAWN");
    private static final Set<String> PRE_FIX_STATUSES = Set.of("RECEIVED", "TRIAGED", "FIXING");

    private static final Map<String, Set<String>> TRANSITIONS = Map.of(
            "RECEIVED", Set.of("TRIAGED", "WITHDRAWN"),
            "TRIAGED", Set.of("FIXING", "WITHDRAWN"),
            "FIXING", Set.of("FIXED", "WITHDRAWN"),
            "FIXED", Set.of("DISCLOSED", "WITHDRAWN"),
            "DISCLOSED", Set.of("WITHDRAWN"),
            "WITHDRAWN", Set.of());

    private final CvdCaseRepository caseRepository;
    private final CvdCaseEventRepository eventRepository;
    private final CvdSyncRunEntityRepository syncRunRepository;
    private final CraProductRepository productRepository;
    private final CsafAdvisoryExportService csafService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public CvdDisclosureService(CvdCaseRepository caseRepository,
                                CvdCaseEventRepository eventRepository,
                                CvdSyncRunEntityRepository syncRunRepository,
                                @Autowired(required = false) CraProductRepository productRepository,
                                @Autowired(required = false) CsafAdvisoryExportService csafService,
                                AuditService auditService) {
        this.caseRepository = caseRepository;
        this.eventRepository = eventRepository;
        this.syncRunRepository = syncRunRepository;
        this.productRepository = productRepository;
        this.csafService = csafService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listCases(UUID tenantId, String q, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        Instant now = Instant.now();
        List<Map<String, Object>> items = new ArrayList<>();
        for (CvdCaseEntity c : casesFor(tenantId)) {
            if (st != null && !st.equals(c.getStatus())) continue;
            if (needle != null) {
                String hay = (c.getTitle() + " " + c.getRemoteId() + " "
                        + nullToEmpty(c.getCve()) + " " + nullToEmpty(c.getSeverity()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(caseView(c, now));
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
        List<CvdCaseEntity> all = casesFor(tenantId);
        int open = 0, disclosed = 0, withdrawn = 0;
        int overdueTriage = 0, overdueFix = 0;
        for (CvdCaseEntity c : all) {
            switch (nullToEmpty(c.getStatus())) {
                case "DISCLOSED" -> disclosed++;
                case "WITHDRAWN" -> withdrawn++;
                default -> {
                    if (OPEN_STATUSES.contains(c.getStatus()) || "RECEIVED".equals(c.getStatus())
                            || "TRIAGED".equals(c.getStatus()) || "FIXING".equals(c.getStatus())
                            || "FIXED".equals(c.getStatus())) {
                        open++;
                    }
                    if (isTriageOverdue(c, now)) overdueTriage++;
                    if (isFixOverdue(c, now)) overdueFix++;
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("open", open);
        out.put("disclosed", disclosed);
        out.put("withdrawn", withdrawn);
        out.put("overdueTriage", overdueTriage);
        out.put("overdueFix", overdueFix);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 133);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncCases(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 10;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }

        List<Map<String, Object>> seeds = seedCases(limit);
        String mode = forceSeed ? "cases-forceSeed" : "cases-seed";
        List<Map<String, Object>> upserted = new ArrayList<>();

        if (!dryRun) {
            for (Map<String, Object> s : seeds) {
                CvdCaseEntity entity = upsertCase(tenantId, s, "SEED", actor);
                upserted.add(caseView(entity, Instant.now()));
            }
            recordRun(tenantId, mode, false, upserted.size(), 0, 0, null, actor);
            auditService.record("CVD_SYNC", actor, "CvdCase", null,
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
        out.put("cue", dryRun ? "Would seed " + upserted.size() + " lab CVD cases" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> createCase(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null || body.get("title") == null) {
            throw new IllegalArgumentException("title is required");
        }
        String title = String.valueOf(body.get("title")).trim();
        if (title.isBlank()) throw new IllegalArgumentException("title is required");

        String cve = body.get("cve") == null ? null : String.valueOf(body.get("cve")).trim().toUpperCase(Locale.ROOT);
        String severity = body.get("severity") == null ? "HIGH" : String.valueOf(body.get("severity")).trim().toUpperCase(Locale.ROOT);
        UUID productId = parseUuid(body, "productId");
        String channel = body.get("reporterChannel") == null ? "FORM"
                : String.valueOf(body.get("reporterChannel")).trim().toUpperCase(Locale.ROOT);

        Instant now = Instant.now();
        CvdCaseEntity entity = new CvdCaseEntity();
        entity.setId(UUID.randomUUID());
        entity.setTenantId(tenantId);
        entity.setRemoteId("cvd-manual-" + now.toEpochMilli());
        entity.setTitle(title);
        entity.setCve(cve);
        entity.setSeverity(severity);
        entity.setProductId(productId);
        entity.setStatus("RECEIVED");
        entity.setReporterChannel(channel);
        entity.setReceivedAt(now);
        entity.setTriageDueAt(now.plus(TRIAGE_SLA));
        entity.setFixDueAt(now.plus(fixSlaFor(severity)));
        entity.setSummary(body.get("summary") == null ? null : String.valueOf(body.get("summary")));
        entity.setSource("MANUAL");
        entity.setCreatedAt(now);
        entity.setUpdatedAt(now);
        caseRepository.save(entity);

        appendEvent(entity.getId(), "RECEIVED", "Case opened via " + channel, actor);

        auditService.record("CVD_CREATE", actor, "CvdCase", entity.getId().toString(),
                "cve=" + nullToEmpty(cve) + " severity=" + severity, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("created", true);
        out.put("case", caseView(entity, now));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> transitionCase(UUID id, Map<String, Object> body,
                                              UUID tenantId, String actor) {
        if (body == null || body.get("toStatus") == null) {
            throw new IllegalArgumentException("toStatus is required");
        }
        boolean dryRun = body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String toStatus = String.valueOf(body.get("toStatus")).trim().toUpperCase(Locale.ROOT);
        String note = body.get("note") == null ? null : String.valueOf(body.get("note")).trim();

        CvdCaseEntity entity = requireCase(id, tenantId);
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
        if ("DISCLOSED".equals(toStatus)) {
            entity.setDisclosedAt(now);
        }
        caseRepository.save(entity);

        String detail = note == null || note.isBlank()
                ? "Transition " + fromStatus + " → " + toStatus
                : note;
        appendEvent(entity.getId(), "STATUS_" + toStatus, detail, actor);

        auditService.record("CVD_TRANSITION", actor, "CvdCase", entity.getId().toString(),
                fromStatus + "->" + toStatus, tenantId);

        out.put("transitioned", true);
        out.put("case", caseView(entity, now));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> linkCsaf(UUID id, Map<String, Object> body,
                                        UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        CvdCaseEntity entity = requireCase(id, tenantId);
        Instant now = Instant.now();

        if (entity.getCsafAdvisoryId() != null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", dryRun);
            out.put("alreadyLinked", true);
            out.put("csafAdvisoryId", entity.getCsafAdvisoryId().toString());
            out.put("case", caseView(entity, now));
            out.put("cue", "Case already linked to CSAF advisory");
            return out;
        }

        if (csafService == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", dryRun);
            out.put("linked", false);
            out.put("csafAvailable", false);
            out.put("cue", "CSAF export service unavailable — link skipped");
            return out;
        }

        Map<String, Object> genBody = new LinkedHashMap<>();
        genBody.put("dryRun", dryRun);
        genBody.put("category", body != null && body.get("category") != null
                ? String.valueOf(body.get("category")) : "SECURITY_ADVISORY");
        if (entity.getCve() != null && !entity.getCve().isBlank()) {
            genBody.put("cve", entity.getCve());
        }
        if (entity.getProductId() != null) {
            genBody.put("productId", entity.getProductId().toString());
        }

        Map<String, Object> generated = csafService.generateAdvisory(genBody, tenantId, actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("csafAvailable", true);
        out.put("generated", generated);

        if (!dryRun && generated.get("advisory") instanceof Map<?, ?> adv
                && adv.get("id") != null) {
            UUID advId = UUID.fromString(String.valueOf(adv.get("id")));
            entity.setCsafAdvisoryId(advId);
            entity.setUpdatedAt(now);
            caseRepository.save(entity);
            appendEvent(entity.getId(), "CSAF_LINKED",
                    "Linked CSAF advisory " + adv.get("trackingId"), actor);
            out.put("linked", true);
            out.put("csafAdvisoryId", advId.toString());
            auditService.record("CVD_CSAF_LINK", actor, "CvdCase", entity.getId().toString(),
                    "csafAdvisoryId=" + advId, tenantId);
        } else {
            out.put("linked", false);
            out.put("wouldLink", true);
        }

        out.put("case", caseView(entity, now));
        out.put("cue", dryRun ? "Would generate/link CSAF advisory (dry-run default)" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> evaluateSla(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Instant now = Instant.now();
        List<CvdCaseEntity> cases = casesFor(tenantId);

        int triageOverdue = 0, fixOverdue = 0, eventsAdded = 0;
        List<Map<String, Object>> cues = new ArrayList<>();

        for (CvdCaseEntity c : cases) {
            if (TERMINAL_STATUSES.contains(c.getStatus())) continue;

            if (isTriageOverdue(c, now)) {
                triageOverdue++;
                cues.add(overdueCue(c, "TRIAGE_OVERDUE", now));
                if (!dryRun) {
                    eventsAdded += maybeAppendSlaEvent(c.getId(), "SLA_TRIAGE_OVERDUE",
                            "Triage SLA breached (24h acknowledge cue)", actor, now);
                }
            }
            if (isFixOverdue(c, now)) {
                fixOverdue++;
                cues.add(overdueCue(c, "FIX_OVERDUE", now));
                if (!dryRun) {
                    eventsAdded += maybeAppendSlaEvent(c.getId(), "SLA_FIX_OVERDUE",
                            "Fix SLA breached (72h critical address cue)", actor, now);
                }
            }
        }

        if (!dryRun) {
            recordRun(tenantId, "evaluate-sla", false, 0, cases.size(), 0,
                    "triageOverdue=" + triageOverdue + " fixOverdue=" + fixOverdue
                            + " events=" + eventsAdded, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("evaluated", cases.size());
        out.put("triageOverdue", triageOverdue);
        out.put("fixOverdue", fixOverdue);
        out.put("eventsAdded", eventsAdded);
        out.put("cues", cues);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> timeline(UUID id, UUID tenantId) {
        CvdCaseEntity entity = requireCase(id, tenantId);
        List<Map<String, Object>> events = new ArrayList<>();
        for (CvdCaseEventEntity e : eventRepository.findByCaseIdOrderByCreatedAtAsc(entity.getId())) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", e.getId().toString());
            m.put("eventType", e.getEventType());
            m.put("detail", e.getDetail());
            m.put("actor", e.getActor());
            m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
            events.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("caseId", entity.getId().toString());
        out.put("status", entity.getStatus());
        out.put("events", events);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> policy() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("framework", "EU CRA Art.11/14");
        out.put("acknowledgeHours", 24);
        out.put("criticalFixHours", 72);
        out.put("triageSla", "Acknowledge receipt and begin triage within 24 hours");
        out.put("fixSla", "Address critical vulnerabilities within 72 hours (lab cue — not legal advice)");
        out.put("supportPeriodPointer", "cra_products.supportPeriodEnd");
        out.put("statusFlow", List.of("RECEIVED", "TRIAGED", "FIXING", "FIXED", "DISCLOSED"));
        out.put("reporterChannels", List.of("EMAIL", "FORM", "CSIRT", "INTERNAL"));
        out.put("csafLink", "Optional CSAF advisory export via Wave 131 when FIXED/DISCLOSED");
        out.put("wave", 133);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean csafDryRun = body == null || body.get("csafDryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("csafDryRun")));

        Map<String, Object> sync = syncCases(
                Map.of("forceSeed", forceSeed, "dryRun", dryRun), tenantId, actor);
        Map<String, Object> sla = evaluateSla(Map.of("dryRun", dryRun), tenantId, actor);

        int linked = 0;
        List<Map<String, Object>> linkResults = new ArrayList<>();
        if (!dryRun) {
            for (CvdCaseEntity c : casesFor(tenantId)) {
                if (!"FIXED".equals(c.getStatus()) || c.getCsafAdvisoryId() != null) continue;
                Map<String, Object> link = linkCsaf(c.getId(),
                        Map.of("dryRun", csafDryRun), tenantId, actor);
                linkResults.add(link);
                if (Boolean.TRUE.equals(link.get("linked"))) linked++;
            }
            recordRun(tenantId, "pull-mapped", false,
                    sync.get("upserted") instanceof Number n ? n.intValue() : 0,
                    sla.get("evaluated") instanceof Number e ? e.intValue() : 0,
                    linked, "csafDryRun=" + csafDryRun, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sync", sync);
        out.put("sla", sla);
        out.put("csafDryRun", csafDryRun);
        out.put("linked", linked);
        out.put("linkResults", linkResults);
        out.put("readiness", dryRun ? Map.of("cue", "dry-run — evaluate after commit") : readiness(tenantId));
        out.put("cue", dryRun
                ? "Would seed cases + evaluate SLA + CSAF link dry-run for FIXED cases"
                : "CVD pull-mapped complete (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        Instant now = Instant.now();
        List<CvdCaseEntity> all = casesFor(tenantId);
        int open = 0, withinSla = 0;
        List<Map<String, Object>> gaps = new ArrayList<>();

        for (CvdCaseEntity c : all) {
            if (TERMINAL_STATUSES.contains(c.getStatus())) continue;
            if (!OPEN_STATUSES.contains(c.getStatus()) && !"RECEIVED".equals(c.getStatus())
                    && !"TRIAGED".equals(c.getStatus()) && !"FIXING".equals(c.getStatus())
                    && !"FIXED".equals(c.getStatus())) {
                continue;
            }
            open++;
            boolean triageOd = isTriageOverdue(c, now);
            boolean fixOd = isFixOverdue(c, now);
            if (!triageOd && !fixOd) {
                withinSla++;
            } else {
                Map<String, Object> gap = overdueCue(c, triageOd ? "TRIAGE_OVERDUE" : "FIX_OVERDUE", now);
                if (triageOd && fixOd) gap.put("bothOverdue", true);
                gaps.add(gap);
            }
        }

        double score = open == 0 ? 100.0 : Math.round(100.0 * withinSla / open * 10.0) / 10.0;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("openCases", open);
        out.put("withinSla", withinSla);
        out.put("gaps", gaps);
        out.put("gapsCount", gaps.size());
        out.put("policy", Map.of(
                "acknowledgeHours", 24,
                "criticalFixHours", 72));
        out.put("wave", 133);
        out.put("cue", CUE);
        return out;
    }

    // --- helpers ---

    private CvdCaseEntity upsertCase(UUID tenantId, Map<String, Object> seed, String source, String actor) {
        String remoteId = String.valueOf(seed.get("remoteId"));
        CvdCaseEntity e = (tenantId == null
                ? caseRepository.findByRemoteId(remoteId)
                : caseRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .or(() -> caseRepository.findByRemoteId(remoteId))
                .orElseGet(CvdCaseEntity::new);

        boolean created = e.getId() == null;
        if (created) {
            e.setId(UUID.randomUUID());
            e.setRemoteId(remoteId);
            e.setCreatedAt(Instant.now());
        }
        e.setTenantId(tenantId);
        e.setTitle(String.valueOf(seed.get("title")));
        e.setCve(seed.get("cve") == null ? null : String.valueOf(seed.get("cve")));
        e.setSeverity(seed.get("severity") == null ? "HIGH" : String.valueOf(seed.get("severity")));
        if (seed.get("productRemoteId") != null && productRepository != null) {
            String pr = String.valueOf(seed.get("productRemoteId"));
            productRepository.findByTenantIdAndRemoteId(tenantId, pr)
                    .or(() -> productRepository.findByRemoteId(pr))
                    .ifPresent(p -> e.setProductId(p.getId()));
        } else if (seed.get("productId") instanceof UUID pid) {
            e.setProductId(pid);
        }
        e.setStatus(String.valueOf(seed.get("status")));
        e.setReporterChannel(String.valueOf(seed.get("reporterChannel")));
        Instant received = seed.get("receivedAt") instanceof Instant i ? i : Instant.now();
        e.setReceivedAt(received);
        e.setTriageDueAt(seed.get("triageDueAt") instanceof Instant td
                ? td : received.plus(TRIAGE_SLA));
        e.setFixDueAt(seed.get("fixDueAt") instanceof Instant fd
                ? fd : received.plus(fixSlaFor(e.getSeverity())));
        e.setSummary(seed.get("summary") == null ? null : String.valueOf(seed.get("summary")));
        e.setSource(source);
        e.setUpdatedAt(Instant.now());
        caseRepository.save(e);

        if (created) {
            appendEvent(e.getId(), "RECEIVED",
                    "Lab case seeded via " + e.getReporterChannel(), actor);
            if (!"RECEIVED".equals(e.getStatus())) {
                appendEvent(e.getId(), "STATUS_" + e.getStatus(),
                        "Seeded at status " + e.getStatus(), "seed");
            }
        }
        return e;
    }

    private List<Map<String, Object>> seedCases(int limit) {
        Instant now = Instant.now();
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(seedEntry("cvd-lab-email-openssl-001",
                "Reporter email — OpenSSL xz backdoor (lab)",
                "CVE-2024-3094", "CRITICAL", "RECEIVED", "EMAIL",
                now.minus(Duration.ofHours(50)), now.minus(Duration.ofHours(26)),
                now.minus(Duration.ofHours(2)), "vulnscan-server"));
        out.add(seedEntry("cvd-lab-form-http2-002",
                "Web form — HTTP/2 Rapid Reset (lab)",
                "CVE-2023-44487", "HIGH", "TRIAGED", "FORM",
                now.minus(Duration.ofHours(30)), now.minus(Duration.ofHours(6)),
                now.plus(Duration.ofHours(42)), "edge-gateway-fw"));
        out.add(seedEntry("cvd-lab-csirt-libwebp-003",
                "CSIRT channel — libwebp heap overflow (lab)",
                "CVE-2023-4863", "HIGH", "FIXING", "CSIRT",
                now.minus(Duration.ofHours(12)), now.plus(Duration.ofHours(12)),
                now.plus(Duration.ofHours(60)), "mobile-sdk"));
        out.add(seedEntry("cvd-lab-internal-buffer-004",
                "Internal pentest — buffer over-read (lab)",
                "CVE-2024-LAB-004", "MEDIUM", "RECEIVED", "INTERNAL",
                now.minus(Duration.ofHours(6)), now.plus(Duration.ofHours(18)),
                now.plus(Duration.ofDays(7)), null));
        return out.subList(0, Math.min(limit, out.size()));
    }

    private Map<String, Object> seedEntry(String remoteId, String title, String cve,
                                           String severity, String status, String channel,
                                           Instant receivedAt, Instant triageDueAt,
                                           Instant fixDueAt, String productRemoteId) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", remoteId);
        m.put("title", title);
        m.put("cve", cve);
        m.put("severity", severity);
        m.put("status", status);
        m.put("reporterChannel", channel);
        m.put("receivedAt", receivedAt);
        m.put("triageDueAt", triageDueAt);
        m.put("fixDueAt", fixDueAt);
        if (productRemoteId != null) m.put("productRemoteId", productRemoteId);
        m.put("summary", "Lab CVD case for CRA Art.11/14 handling workflow demo");
        return m;
    }

    private Map<String, Object> seedPreview(Map<String, Object> seed) {
        Map<String, Object> m = new LinkedHashMap<>(seed);
        m.put("remoteId", seed.get("remoteId"));
        m.put("status", seed.get("status"));
        return m;
    }

    private CvdCaseEntity requireCase(UUID id, UUID tenantId) {
        CvdCaseEntity entity = caseRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Case not found"));
        if (tenantId != null && entity.getTenantId() != null && !tenantId.equals(entity.getTenantId())) {
            throw new IllegalArgumentException("Case not found");
        }
        return entity;
    }

    private void validateTransition(String from, String to) {
        Set<String> allowed = TRANSITIONS.getOrDefault(from, Set.of());
        if (!allowed.contains(to)) {
            throw new IllegalArgumentException("Invalid transition " + from + " → " + to);
        }
    }

    private void appendEvent(UUID caseId, String eventType, String detail, String actor) {
        CvdCaseEventEntity e = new CvdCaseEventEntity();
        e.setId(UUID.randomUUID());
        e.setCaseId(caseId);
        e.setEventType(eventType);
        e.setDetail(detail);
        e.setActor(actor);
        e.setCreatedAt(Instant.now());
        eventRepository.save(e);
    }

    private int maybeAppendSlaEvent(UUID caseId, String eventType, String detail,
                                    String actor, Instant now) {
        List<CvdCaseEventEntity> recent = eventRepository.findByCaseIdOrderByCreatedAtDesc(caseId);
        for (CvdCaseEventEntity e : recent) {
            if (eventType.equals(e.getEventType())
                    && e.getCreatedAt() != null
                    && e.getCreatedAt().isAfter(now.minus(Duration.ofHours(1)))) {
                return 0;
            }
        }
        appendEvent(caseId, eventType, detail, actor);
        return 1;
    }

    private boolean isTriageOverdue(CvdCaseEntity c, Instant now) {
        if (!"RECEIVED".equals(c.getStatus())) return false;
        return c.getTriageDueAt() != null && now.isAfter(c.getTriageDueAt());
    }

    private boolean isFixOverdue(CvdCaseEntity c, Instant now) {
        if (!PRE_FIX_STATUSES.contains(c.getStatus())) return false;
        return c.getFixDueAt() != null && now.isAfter(c.getFixDueAt());
    }

    private Map<String, Object> overdueCue(CvdCaseEntity c, String kind, Instant now) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("caseId", c.getId().toString());
        m.put("remoteId", c.getRemoteId());
        m.put("title", c.getTitle());
        m.put("status", c.getStatus());
        m.put("severity", c.getSeverity());
        m.put("kind", kind);
        m.put("triageDueAt", c.getTriageDueAt() == null ? null : c.getTriageDueAt().toString());
        m.put("fixDueAt", c.getFixDueAt() == null ? null : c.getFixDueAt().toString());
        m.put("overdueHours", kind.startsWith("TRIAGE") && c.getTriageDueAt() != null
                ? Duration.between(c.getTriageDueAt(), now).toHours()
                : c.getFixDueAt() != null ? Duration.between(c.getFixDueAt(), now).toHours() : 0);
        return m;
    }

    private Map<String, Object> caseView(CvdCaseEntity c, Instant now) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.getId().toString());
        m.put("remoteId", c.getRemoteId());
        m.put("title", c.getTitle());
        m.put("cve", c.getCve());
        m.put("severity", c.getSeverity());
        m.put("productId", c.getProductId() == null ? null : c.getProductId().toString());
        m.put("status", c.getStatus());
        m.put("reporterChannel", c.getReporterChannel());
        m.put("receivedAt", c.getReceivedAt() == null ? null : c.getReceivedAt().toString());
        m.put("triageDueAt", c.getTriageDueAt() == null ? null : c.getTriageDueAt().toString());
        m.put("fixDueAt", c.getFixDueAt() == null ? null : c.getFixDueAt().toString());
        m.put("disclosedAt", c.getDisclosedAt() == null ? null : c.getDisclosedAt().toString());
        m.put("csafAdvisoryId", c.getCsafAdvisoryId() == null ? null : c.getCsafAdvisoryId().toString());
        m.put("summary", c.getSummary());
        m.put("source", c.getSource());
        m.put("triageOverdue", isTriageOverdue(c, now));
        m.put("fixOverdue", isFixOverdue(c, now));
        m.put("createdAt", c.getCreatedAt() == null ? null : c.getCreatedAt().toString());
        return m;
    }

    private Duration fixSlaFor(String severity) {
        if ("CRITICAL".equals(severity) || "HIGH".equals(severity)) {
            return FIX_SLA_CRITICAL;
        }
        return Duration.ofDays(7);
    }

    private List<CvdCaseEntity> casesFor(UUID tenantId) {
        if (tenantId == null) return caseRepository.findAllByOrderByReceivedAtDesc();
        List<CvdCaseEntity> t = caseRepository.findByTenantIdOrderByReceivedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return caseRepository.findAllByOrderByReceivedAtDesc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CvdSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CvdSyncRunEntity r : runs) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("evaluated", r.getEvaluated());
            m.put("linked", r.getLinked());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun,
                           int upserted, int evaluated, int linked,
                           String detail, String actor) {
        CvdSyncRunEntity r = new CvdSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setEvaluated(evaluated);
        r.setLinked(linked);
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
