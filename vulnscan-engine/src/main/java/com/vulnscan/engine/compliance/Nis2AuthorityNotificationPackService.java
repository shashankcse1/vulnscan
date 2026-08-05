package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.Nis2AuthorityPackEntity;
import com.vulnscan.core.entity.Nis2AuthorityPackSyncRunEntity;
import com.vulnscan.core.entity.Nis2IncidentEntity;
import com.vulnscan.core.entity.Nis2IncidentEventEntity;
import com.vulnscan.core.repository.Nis2AuthorityPackRepository;
import com.vulnscan.core.repository.Nis2AuthorityPackSyncRunRepository;
import com.vulnscan.core.repository.Nis2IncidentEventRepository;
import com.vulnscan.core.repository.Nis2IncidentRepository;
import com.vulnscan.engine.audit.AuditService;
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
import java.util.Set;
import java.util.UUID;

/**
 * Wave 150 — NIS2 competent-authority notification pack lite.
 * Assemble authority-facing notification evidence packs from Wave 138 incidents
 * for sneakernet/email-attachment style export — not national CSIRT portal SaaS
 * / not live ENISA/CSIRT filing / not ServiceNow SecOps.
 */
@Service
public class Nis2AuthorityNotificationPackService {

    public static final String CUE =
            "NIS2 authority notification pack lite — not national CSIRT portal SaaS / not live ENISA/CSIRT filing / not ServiceNow SecOps";

    private static final Set<String> PACK_TYPES = Set.of(
            "EARLY_WARNING", "NOTIFICATION", "FINAL_REPORT", "FULL");

    private static final Map<String, Map<String, String>> AUTHORITY_CUES = Map.of(
            "DE", Map.of("authorityName", "BSI (lab cue)", "memberState", "DE"),
            "FR", Map.of("authorityName", "ANSSI (lab cue)", "memberState", "FR"),
            "NL", Map.of("authorityName", "NCSC-NL (lab cue)", "memberState", "NL"));

    private final Nis2AuthorityPackRepository packRepository;
    private final Nis2AuthorityPackSyncRunRepository syncRunRepository;
    private final Nis2IncidentRepository incidentRepository;
    private final Nis2IncidentEventRepository eventRepository;
    private final Nis2IncidentNotificationService nis2Service;
    private final ObjectProvider<Nis2EntityRegistryService> entityRegistryProvider;
    private final ObjectProvider<Nis2EntityMeasuresCoverageService> entityMeasuresCoverageProvider;
    private final ObjectProvider<com.vulnscan.engine.ci.SarifMergeBoardService> sarifMergeProvider;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public Nis2AuthorityNotificationPackService(Nis2AuthorityPackRepository packRepository,
                                                  Nis2AuthorityPackSyncRunRepository syncRunRepository,
                                                  Nis2IncidentRepository incidentRepository,
                                                  Nis2IncidentEventRepository eventRepository,
                                                  @Autowired(required = false) Nis2IncidentNotificationService nis2Service,
                                                  ObjectProvider<Nis2EntityRegistryService> entityRegistryProvider,
                                                  ObjectProvider<Nis2EntityMeasuresCoverageService> entityMeasuresCoverageProvider,
                                                  ObjectProvider<com.vulnscan.engine.ci.SarifMergeBoardService> sarifMergeProvider,
                                                  AuditService auditService) {
        this.packRepository = packRepository;
        this.syncRunRepository = syncRunRepository;
        this.incidentRepository = incidentRepository;
        this.eventRepository = eventRepository;
        this.nis2Service = nis2Service;
        this.entityRegistryProvider = entityRegistryProvider;
        this.entityMeasuresCoverageProvider = entityMeasuresCoverageProvider;
        this.sarifMergeProvider = sarifMergeProvider;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPacks(UUID tenantId, String q, String packType, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String pt = packType == null || packType.isBlank() ? null : packType.trim().toUpperCase(Locale.ROOT);
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);

        List<Map<String, Object>> items = new ArrayList<>();
        for (Nis2AuthorityPackEntity p : packsFor(tenantId)) {
            if (pt != null && !pt.equals(p.getPackType())) continue;
            if (st != null && !st.equals(p.getStatus())) continue;
            if (needle != null) {
                String hay = (p.getTitle() + " " + p.getRemoteId() + " "
                        + nullToEmpty(p.getAuthorityName()) + " " + nullToEmpty(p.getMemberState())
                        + " " + nullToEmpty(p.getPackType()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(packView(p));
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
        List<Nis2AuthorityPackEntity> packs = packsFor(tenantId);
        int draft = 0, ready = 0, exported = 0, delivered = 0;
        for (Nis2AuthorityPackEntity p : packs) {
            switch (p.getStatus()) {
                case "DRAFT" -> draft++;
                case "READY" -> ready++;
                case "EXPORTED" -> exported++;
                case "DELIVERED" -> delivered++;
                default -> { }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packs", packs.size());
        out.put("draft", draft);
        out.put("ready", ready);
        out.put("exported", exported);
        out.put("delivered", delivered);
        out.put("incidents", incidentsFor(tenantId).size());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 150);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncPacks(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        int incidentsEnsured = 0;
        if (!dryRun && nis2Service != null) {
            Map<String, Object> sync = nis2Service.syncIncidents(
                    Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);
            incidentsEnsured = sync.get("upserted") instanceof Number n ? n.intValue() : 0;
        }

        List<Map<String, Object>> seeds = seedPacks(tenantId);
        String mode = forceSeed ? "packs-forceSeed" : "packs-seed";
        List<Map<String, Object>> upserted = new ArrayList<>();

        if (!dryRun) {
            for (Map<String, Object> s : seeds) {
                upserted.add(packView(upsertPack(tenantId, s, "SEED")));
            }
            recordRun(tenantId, mode, false, upserted.size(), 0,
                    "incidents=" + incidentsEnsured + "; packs=" + upserted.size(), actor);
            auditService.record("NIS2_AUTHORITY_PACK_SYNC", actor, "Nis2AuthorityPack", null,
                    "upserted=" + upserted.size() + " incidents=" + incidentsEnsured, tenantId);
        } else {
            upserted.addAll(seeds);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("incidentsEnsured", incidentsEnsured);
        out.put("checked", seeds.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? seeds : upserted);
        out.put("cue", dryRun
                ? "Authority pack sync dry-run — set dryRun:false; forceSeed for lab"
                : "NIS2 authority packs seeded (lab catalog; " + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> generatePack(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String packType = body == null || body.get("packType") == null
                ? "FULL" : String.valueOf(body.get("packType")).toUpperCase(Locale.ROOT);
        if (!PACK_TYPES.contains(packType)) {
            throw new IllegalArgumentException("packType must be one of " + PACK_TYPES);
        }

        UUID incidentId = parseUuid(body, "incidentId");
        List<Nis2IncidentEntity> targets = new ArrayList<>();
        if (incidentId != null) {
            targets.add(requireIncident(incidentId, tenantId));
        } else {
            targets.addAll(incidentsFor(tenantId));
            if (targets.isEmpty()) {
                throw new IllegalArgumentException("No NIS2 incidents — sync first");
            }
        }

        List<Map<String, Object>> generated = new ArrayList<>();
        Instant now = Instant.now();
        for (Nis2IncidentEntity incident : targets) {
            Map<String, Object> payload = buildPackPayload(incident, packType, now);
            if (dryRun) {
                Map<String, Object> preview = new LinkedHashMap<>();
                preview.put("incidentId", incident.getId().toString());
                preview.put("incidentTitle", incident.getTitle());
                preview.put("packType", packType);
                preview.put("artifactCount", payload.get("artifactCount"));
                preview.put("memberState", payload.get("memberState"));
                preview.put("dryRun", true);
                generated.add(preview);
            } else {
                Nis2AuthorityPackEntity row = persistGeneratedPack(tenantId, incident, packType, payload, now);
                generated.add(packView(row));
            }
        }

        if (!dryRun) {
            recordRun(tenantId, "generate-" + packType, false, 0, generated.size(),
                    "packs=" + generated.size(), actor);
            auditService.record("NIS2_AUTHORITY_PACK_GENERATE", actor, "Nis2AuthorityPack", packType,
                    "generated=" + generated.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("packType", packType);
        out.put("generated", generated.size());
        out.put("items", generated);
        out.put("cue", dryRun
                ? "Authority pack generate dry-run — set dryRun:false to persist"
                : "NIS2 authority packs generated (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> exportPack(UUID packId, UUID tenantId) {
        Nis2AuthorityPackEntity p = requirePack(packId, tenantId);
        Instant now = Instant.now();
        if (p.getExportedAt() == null) {
            p.setExportedAt(now);
            p.setStatus("EXPORTED");
            p.setUpdatedAt(now);
            packRepository.save(p);
        }
        Map<String, Object> out = packView(p);
        out.put("payload", parseJson(p.getPayloadJson()));
        out.put("summary", parseJson(p.getSummaryJson()));
        out.put("exportFormat", "json-attachment");
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> deliverPack(UUID packId, Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Nis2AuthorityPackEntity p = requirePack(packId, tenantId);

        String channel = body != null && body.get("channel") != null
                ? String.valueOf(body.get("channel")) : "sneakernet-attachment";
        Instant deliveredAt = Instant.now();
        String detail = "channel=" + channel + "; authority="
                + nullToEmpty(p.getAuthorityName())
                + "; memberState=" + nullToEmpty(p.getMemberState())
                + "; dryRun=" + dryRun + " (no live CSIRT submit / no email MTA)";

        Map<String, Object> summary = parseJson(p.getSummaryJson());
        summary.put("delivered", !dryRun);
        summary.put("deliveredAt", deliveredAt.toString());
        summary.put("deliveryChannel", channel);
        summary.put("deliveryDetail", detail);

        if (!dryRun) {
            p.setSummaryJson(toJson(summary));
            p.setStatus("DELIVERED");
            p.setDeliveredAt(deliveredAt);
            p.setUpdatedAt(deliveredAt);
            packRepository.save(p);
            auditService.record("NIS2_AUTHORITY_PACK_DELIVER", actor, "Nis2AuthorityPack",
                    p.getId().toString(), detail, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packId", p.getId().toString());
        out.put("dryRun", dryRun);
        out.put("delivered", !dryRun);
        out.put("channel", channel);
        out.put("detail", detail);
        out.put("cue", dryRun
                ? "Delivery dry-run — set dryRun:false to mark DELIVERED (no live CSIRT submit)"
                : "NIS2 authority pack marked DELIVERED — sneakernet/export channel only (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> sync = syncPacks(
                Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);

        List<Map<String, Object>> results = new ArrayList<>();
        int generated = 0;
        for (Nis2IncidentEntity incident : incidentsFor(tenantId)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("incidentId", incident.getId().toString());
            row.put("incidentTitle", incident.getTitle());
            if (dryRun) {
                Map<String, Object> preview = buildPackPayload(incident, "FULL", Instant.now());
                row.put("wouldGenerate", true);
                row.put("artifactCount", preview.get("artifactCount"));
            } else {
                Map<String, Object> payload = buildPackPayload(incident, "FULL", Instant.now());
                Nis2AuthorityPackEntity pack = persistGeneratedPack(
                        tenantId, incident, "FULL", payload, Instant.now());
                generated++;
                row.put("packId", pack.getId().toString());
                row.put("status", pack.getStatus());
            }
            results.add(row);
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun,
                sync.get("upserted") instanceof Number n ? n.intValue() : 0,
                generated,
                "incidents=" + results.size(), actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("packsUpserted", sync.get("upserted"));
        out.put("packsGenerated", generated);
        out.put("items", results);
        out.put("readiness", dryRun ? Map.of("cue", "dry-run — evaluate after commit") : readiness(tenantId));
        out.put("cue", dryRun
                ? "Would sync authority packs + generate FULL pack per incident"
                : "NIS2 authority pull-mapped complete (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<Nis2IncidentEntity> incidents = incidentsFor(tenantId);
        int openIncidents = 0, withReadyPack = 0;
        Instant now = Instant.now();

        for (Nis2IncidentEntity i : incidents) {
            if ("CLOSED".equals(i.getStatus())) continue;
            openIncidents++;
            List<Nis2AuthorityPackEntity> incidentPacks =
                    packRepository.findByIncidentIdOrderByCreatedAtDesc(i.getId());
            boolean hasReady = incidentPacks.stream()
                    .anyMatch(p -> "READY".equals(p.getStatus()) || "EXPORTED".equals(p.getStatus())
                            || "DELIVERED".equals(p.getStatus()));
            if (hasReady) withReadyPack++;
        }

        double score = openIncidents == 0 ? 100.0
                : Math.round(100.0 * withReadyPack / openIncidents * 10.0) / 10.0;
        long readyPacks = packRepository.countByStatus("READY")
                + packRepository.countByStatus("EXPORTED")
                + packRepository.countByStatus("DELIVERED");

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("openIncidents", openIncidents);
        out.put("incidentsWithReadyPack", withReadyPack);
        out.put("packsReady", readyPacks);
        out.put("packsTotal", packsFor(tenantId).size());
        out.put("wave", 150);
        out.put("cue", CUE);
        return out;
    }

    // --- pack building ---

    private Map<String, Object> buildPackPayload(Nis2IncidentEntity incident, String packType, Instant now) {
        String memberState = pickMemberState(incident);
        Map<String, String> authority = AUTHORITY_CUES.getOrDefault(memberState, AUTHORITY_CUES.get("DE"));

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("wave", 150);
        payload.put("packType", packType);
        payload.put("generatedAt", now.toString());
        payload.put("authorityName", authority.get("authorityName"));
        payload.put("memberState", authority.get("memberState"));
        payload.put("exportChannel", "sneakernet-or-email-attachment");
        payload.put("notLiveFiling", true);

        Map<String, Object> incidentMeta = incidentMeta(incident, now);
        payload.put("incident", incidentMeta);

        List<Map<String, Object>> timeline = timelineEvents(incident.getId());
        payload.put("timeline", timeline);

        Map<String, Object> slaCues = slaCues(incident, now);
        payload.put("slaCues", slaCues);

        List<Map<String, Object>> sections = new ArrayList<>();
        if ("EARLY_WARNING".equals(packType) || "FULL".equals(packType)) {
            sections.add(section("early-warning", "24h Art.23 early warning cue",
                    incident, slaCues, "EARLY_WARNING"));
        }
        if ("NOTIFICATION".equals(packType) || "FULL".equals(packType)) {
            sections.add(section("incident-notification", "72h Art.23 notification cue",
                    incident, slaCues, "NOTIFICATION"));
        }
        if ("FINAL_REPORT".equals(packType) || "FULL".equals(packType)) {
            sections.add(section("final-report", "~30d Art.23 final report cue",
                    incident, slaCues, "FINAL_REPORT"));
        }
        payload.put("sections", sections);
        payload.put("artifactCount", sections.size() + 2);

        Nis2EntityRegistryService registry = entityRegistryProvider.getIfAvailable();
        if (registry != null) {
            payload.put("entities", registry.excerpt(incident.getTenantId()));
        }

        Nis2EntityMeasuresCoverageService coverage = entityMeasuresCoverageProvider.getIfAvailable();
        if (coverage != null) {
            payload.put("entityMeasuresCoverage", coverage.excerpt(incident.getTenantId()));
        }

        com.vulnscan.engine.ci.SarifMergeBoardService sarif = sarifMergeProvider.getIfAvailable();
        if (sarif != null) {
            try {
                Map<String, Object> excerpt = sarif.excerpt(incident.getTenantId());
                Map<String, Object> slim = new LinkedHashMap<>();
                slim.put("itemCount", excerpt.get("itemCount"));
                slim.put("taggedCount", excerpt.get("taggedCount"));
                slim.put("byArticle", excerpt.get("byArticle"));
                slim.put("wave", excerpt.get("wave"));
                payload.put("sarifMergeExcerpt", slim);
            } catch (Exception ignored) {
                // best-effort
            }
        }

        payload.put("cue", CUE);
        return payload;
    }

    private Map<String, Object> section(String code, String label, Nis2IncidentEntity incident,
                                        Map<String, Object> slaCues, String phase) {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("code", code);
        s.put("label", label);
        s.put("phase", phase);
        s.put("incidentStatus", incident.getStatus());
        s.put("severity", incident.getSeverity());
        s.put("entityType", incident.getEntityType());
        s.put("impactSummary", incident.getImpactSummary());
        s.put("sla", slaCues.get(phase.toLowerCase(Locale.ROOT) + "Cue"));
        s.put("readyForExport", true);
        s.put("liveCsirtSubmit", false);
        return s;
    }

    private Map<String, Object> slaCues(Nis2IncidentEntity i, Instant now) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("early_warningCue", slaCue("EARLY_WARNING", i.getEarlyWarningDueAt(),
                i.getEarlyWarningSentAt(), now, 24));
        out.put("notificationCue", slaCue("NOTIFICATION", i.getNotificationDueAt(),
                i.getNotificationSentAt(), now, 72));
        out.put("final_reportCue", slaCue("FINAL_REPORT", i.getFinalReportDueAt(),
                i.getFinalReportSentAt(), now, 720));
        return out;
    }

    private Map<String, Object> slaCue(String phase, Instant dueAt, Instant sentAt, Instant now, long hoursSla) {
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("phase", phase);
        c.put("slaHours", hoursSla);
        c.put("dueAt", dueAt == null ? null : dueAt.toString());
        c.put("sentAt", sentAt == null ? null : sentAt.toString());
        c.put("overdue", sentAt == null && dueAt != null && now.isAfter(dueAt));
        c.put("met", sentAt != null);
        return c;
    }

    private Map<String, Object> incidentMeta(Nis2IncidentEntity i, Instant now) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", i.getId().toString());
        m.put("remoteId", i.getRemoteId());
        m.put("title", i.getTitle());
        m.put("severity", i.getSeverity());
        m.put("status", i.getStatus());
        m.put("entityType", i.getEntityType());
        m.put("impactSummary", i.getImpactSummary());
        m.put("detectedAt", i.getCreatedAt() == null ? null : i.getCreatedAt().toString());
        m.put("relatedCvdCaseId", i.getRelatedCvdCaseId() == null ? null : i.getRelatedCvdCaseId().toString());
        m.put("earlyWarningOverdue", i.getEarlyWarningSentAt() == null
                && i.getEarlyWarningDueAt() != null && now.isAfter(i.getEarlyWarningDueAt()));
        m.put("notificationOverdue", i.getNotificationSentAt() == null
                && i.getNotificationDueAt() != null && now.isAfter(i.getNotificationDueAt()));
        m.put("finalReportOverdue", i.getFinalReportSentAt() == null
                && i.getFinalReportDueAt() != null && now.isAfter(i.getFinalReportDueAt()));
        return m;
    }

    private List<Map<String, Object>> timelineEvents(UUID incidentId) {
        List<Map<String, Object>> events = new ArrayList<>();
        for (Nis2IncidentEventEntity e : eventRepository.findByIncidentIdOrderByCreatedAtAsc(incidentId)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("eventType", e.getEventType());
            m.put("detail", e.getDetail());
            m.put("actor", e.getActor());
            m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
            events.add(m);
        }
        return events;
    }

    private String pickMemberState(Nis2IncidentEntity incident) {
        int hash = Math.abs(nullToEmpty(incident.getRemoteId()).hashCode() % 3);
        return switch (hash) {
            case 1 -> "FR";
            case 2 -> "NL";
            default -> "DE";
        };
    }

    // --- persistence ---

    private Nis2AuthorityPackEntity persistGeneratedPack(UUID tenantId, Nis2IncidentEntity incident,
                                                         String packType, Map<String, Object> payload,
                                                         Instant now) {
        String memberState = String.valueOf(payload.get("memberState"));
        Map<String, String> authority = AUTHORITY_CUES.getOrDefault(memberState, AUTHORITY_CUES.get("DE"));
        String remoteId = "authpack-" + incident.getRemoteId() + "-" + packType.toLowerCase(Locale.ROOT);

        Nis2AuthorityPackEntity row = packRepository.findByTenantIdAndRemoteId(tenantId, remoteId)
                .or(() -> packRepository.findByRemoteId(remoteId))
                .orElseGet(Nis2AuthorityPackEntity::new);
        if (row.getId() == null) {
            row.setId(UUID.randomUUID());
            row.setRemoteId(remoteId);
            row.setCreatedAt(now);
        }
        row.setTenantId(tenantId);
        row.setIncidentId(incident.getId());
        row.setPackType(packType);
        row.setTitle(incident.getTitle() + " — " + packType + " authority pack");
        row.setStatus("READY");
        row.setAuthorityName(authority.get("authorityName"));
        row.setMemberState(authority.get("memberState"));
        row.setSource("GENERATED");

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("incidentId", incident.getId().toString());
        summary.put("incidentTitle", incident.getTitle());
        summary.put("packType", packType);
        summary.put("artifactCount", payload.get("artifactCount"));
        summary.put("authorityName", row.getAuthorityName());
        summary.put("memberState", row.getMemberState());
        summary.put("generatedAt", now.toString());
        row.setSummaryJson(toJson(summary));
        row.setPayloadJson(toJson(payload));
        row.setUpdatedAt(now);
        return packRepository.save(row);
    }

    private Nis2AuthorityPackEntity upsertPack(UUID tenantId, Map<String, Object> seed, String source) {
        String remoteId = String.valueOf(seed.get("remoteId"));
        Nis2AuthorityPackEntity e = packRepository.findByTenantIdAndRemoteId(tenantId, remoteId)
                .or(() -> packRepository.findByRemoteId(remoteId))
                .orElseGet(Nis2AuthorityPackEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setRemoteId(remoteId);
            e.setCreatedAt(Instant.now());
        }
        e.setTenantId(tenantId);
        e.setPackType(String.valueOf(seed.get("packType")));
        e.setTitle(String.valueOf(seed.get("title")));
        e.setStatus(String.valueOf(seed.get("status")));
        e.setAuthorityName(String.valueOf(seed.get("authorityName")));
        e.setMemberState(String.valueOf(seed.get("memberState")));
        e.setSource(source);
        if (seed.get("incidentRemoteId") != null) {
            String incRemote = String.valueOf(seed.get("incidentRemoteId"));
            incidentRepository.findByTenantIdAndRemoteId(tenantId, incRemote)
                    .or(() -> incidentRepository.findByRemoteId(incRemote))
                    .ifPresent(i -> e.setIncidentId(i.getId()));
        }
        e.setUpdatedAt(Instant.now());
        return packRepository.save(e);
    }

    private List<Map<String, Object>> seedPacks(UUID tenantId) {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(seedRow("authpack-lab-de-early", "Lab DE early-warning shell",
                "EARLY_WARNING", "DRAFT", "BSI (lab cue)", "DE", "nis2-lab-ransomware-001"));
        out.add(seedRow("authpack-lab-fr-notify", "Lab FR notification shell",
                "NOTIFICATION", "DRAFT", "ANSSI (lab cue)", "FR", "nis2-lab-ddos-002"));
        out.add(seedRow("authpack-lab-nl-final", "Lab NL final-report shell",
                "FINAL_REPORT", "DRAFT", "NCSC-NL (lab cue)", "NL", "nis2-lab-data-leak-003"));
        return out;
    }

    private Map<String, Object> seedRow(String remoteId, String title, String packType,
                                        String status, String authorityName, String memberState,
                                        String incidentRemoteId) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("remoteId", remoteId);
        row.put("title", title);
        row.put("packType", packType);
        row.put("status", status);
        row.put("authorityName", authorityName);
        row.put("memberState", memberState);
        row.put("incidentRemoteId", incidentRemoteId);
        return row;
    }

    // --- views / helpers ---

    private Nis2AuthorityPackEntity requirePack(UUID packId, UUID tenantId) {
        Nis2AuthorityPackEntity p = packRepository.findById(packId)
                .orElseThrow(() -> new IllegalArgumentException("NIS2 authority pack not found"));
        if (tenantId != null && p.getTenantId() != null && !tenantId.equals(p.getTenantId())) {
            throw new IllegalArgumentException("NIS2 authority pack not found");
        }
        return p;
    }

    private Nis2IncidentEntity requireIncident(UUID id, UUID tenantId) {
        Nis2IncidentEntity entity = incidentRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Incident not found"));
        if (tenantId != null && entity.getTenantId() != null && !tenantId.equals(entity.getTenantId())) {
            throw new IllegalArgumentException("Incident not found");
        }
        return entity;
    }

    private List<Nis2AuthorityPackEntity> packsFor(UUID tenantId) {
        if (tenantId == null) return packRepository.findAllByOrderByCreatedAtDesc();
        List<Nis2AuthorityPackEntity> t = packRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return packRepository.findAllByOrderByCreatedAtDesc();
    }

    private List<Nis2IncidentEntity> incidentsFor(UUID tenantId) {
        if (tenantId == null) return incidentRepository.findAllByOrderByCreatedAtDesc();
        List<Nis2IncidentEntity> t = incidentRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return incidentRepository.findAllByOrderByCreatedAtDesc();
    }

    private Map<String, Object> packView(Nis2AuthorityPackEntity p) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", p.getId().toString());
        out.put("remoteId", p.getRemoteId());
        out.put("incidentId", p.getIncidentId() == null ? null : p.getIncidentId().toString());
        out.put("packType", p.getPackType());
        out.put("title", p.getTitle());
        out.put("status", p.getStatus());
        out.put("authorityName", p.getAuthorityName());
        out.put("memberState", p.getMemberState());
        out.put("source", p.getSource());
        out.put("exportedAt", p.getExportedAt() == null ? null : p.getExportedAt().toString());
        out.put("deliveredAt", p.getDeliveredAt() == null ? null : p.getDeliveredAt().toString());
        out.put("createdAt", p.getCreatedAt() == null ? null : p.getCreatedAt().toString());
        out.put("updatedAt", p.getUpdatedAt() == null ? null : p.getUpdatedAt().toString());
        return out;
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<Nis2AuthorityPackSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (Nis2AuthorityPackSyncRunEntity r : runs) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("mode", r.getMode());
            row.put("dryRun", r.isDryRun());
            row.put("upserted", r.getUpserted());
            row.put("generated", r.getGenerated());
            row.put("createdAt", r.getCreatedAt().toString());
            out.add(row);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int generated, String detail, String actor) {
        Nis2AuthorityPackSyncRunEntity run = new Nis2AuthorityPackSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setUpserted(upserted);
        run.setGenerated(generated);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private UUID parseUuid(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        try {
            return UUID.fromString(String.valueOf(body.get(key)));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> parseJson(String json) {
        if (json == null || json.isBlank()) return new LinkedHashMap<>();
        try {
            return mapper.readValue(json, Map.class);
        } catch (Exception e) {
            return Map.of("raw", json);
        }
    }

    private String toJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
