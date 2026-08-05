package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.DoraRoiEntryEntity;
import com.vulnscan.core.entity.DoraSupervisoryPackEntity;
import com.vulnscan.core.entity.DoraSupervisoryPackSyncRunEntity;
import com.vulnscan.core.repository.DoraRoiEntryRepository;
import com.vulnscan.core.repository.DoraSupervisoryPackRepository;
import com.vulnscan.core.repository.DoraSupervisoryPackSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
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
 * Wave 152 — DORA RoI supervisory export pack deepen lite.
 * Authority/supervisor-facing Register of Information export packs from Wave 134 RoI
 * (CSV-ish JSON + summary gaps + seal cue) — not ESMA/ECB live filing SaaS
 * / not full RTS spreadsheet product.
 */
@Service
public class DoraSupervisoryExportService {

    public static final String CUE =
            "DORA RoI supervisory export pack lite — not ESMA/ECB live filing SaaS / not full RTS spreadsheet product";

    private static final Set<String> PACK_TYPES = Set.of(
            "ROI_REGISTER", "GAP_SUMMARY", "FULL", "TLPT", "ICT_INCIDENT");

    private static final Map<String, Map<String, String>> AUTHORITY_CUES = Map.of(
            "DE", Map.of("authorityName", "BaFin/ECB (lab cue)", "memberState", "DE"),
            "FR", Map.of("authorityName", "ACPR (lab cue)", "memberState", "FR"),
            "NL", Map.of("authorityName", "DNB (lab cue)", "memberState", "NL"));

    private final DoraSupervisoryPackRepository packRepository;
    private final DoraSupervisoryPackSyncRunRepository syncRunRepository;
    private final DoraRoiEntryRepository entryRepository;
    private final DoraRegisterOfInformationService doraRoiService;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public DoraSupervisoryExportService(DoraSupervisoryPackRepository packRepository,
                                          DoraSupervisoryPackSyncRunRepository syncRunRepository,
                                          DoraRoiEntryRepository entryRepository,
                                          @Autowired(required = false) DoraRegisterOfInformationService doraRoiService,
                                          ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider,
                                          AuditService auditService) {
        this.packRepository = packRepository;
        this.syncRunRepository = syncRunRepository;
        this.entryRepository = entryRepository;
        this.doraRoiService = doraRoiService;
        this.capsuleServiceProvider = capsuleServiceProvider;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPacks(UUID tenantId, String q, String packType, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String pt = packType == null || packType.isBlank() ? null : packType.trim().toUpperCase(Locale.ROOT);
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);

        List<Map<String, Object>> items = new ArrayList<>();
        for (DoraSupervisoryPackEntity p : packsFor(tenantId)) {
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
        List<DoraSupervisoryPackEntity> packs = packsFor(tenantId);
        int draft = 0, ready = 0, exported = 0, delivered = 0;
        for (DoraSupervisoryPackEntity p : packs) {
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
        out.put("roiEntries", entriesFor(tenantId).size());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 152);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncPacks(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        int entriesEnsured = 0;
        int evaluated = 0;
        if (!dryRun && doraRoiService != null) {
            Map<String, Object> sync = doraRoiService.syncEntries(
                    Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);
            entriesEnsured = sync.get("upserted") instanceof Number n ? n.intValue() : 0;
            Map<String, Object> eval = doraRoiService.evaluate(Map.of(), tenantId, actor);
            evaluated = eval.get("evaluated") instanceof Number n ? n.intValue() : 0;
        }

        List<Map<String, Object>> seeds = seedPacks();
        String mode = forceSeed ? "supervisory-forceSeed" : "supervisory-seed";
        List<Map<String, Object>> upserted = new ArrayList<>();

        if (!dryRun) {
            for (Map<String, Object> s : seeds) {
                upserted.add(packView(upsertPack(tenantId, s, "SEED")));
            }
            recordRun(tenantId, mode, false, upserted.size(), 0,
                    "entries=" + entriesEnsured + "; evaluated=" + evaluated + "; packs=" + upserted.size(), actor);
            auditService.record("DORA_SUPERVISORY_PACK_SYNC", actor, "DoraSupervisoryPack", null,
                    "upserted=" + upserted.size() + " entries=" + entriesEnsured, tenantId);
        } else {
            upserted.addAll(seeds);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("entriesEnsured", entriesEnsured);
        out.put("evaluated", evaluated);
        out.put("checked", seeds.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? seeds : upserted);
        out.put("cue", dryRun
                ? "Supervisory pack sync dry-run — set dryRun:false; forceSeed for lab"
                : "DORA supervisory packs seeded (lab catalog; " + CUE + ")");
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

        List<DoraRoiEntryEntity> entries = entriesFor(tenantId);
        if (entries.isEmpty()) {
            throw new IllegalArgumentException("No DORA RoI entries — sync first");
        }

        String memberState = pickMemberState(tenantId, entries);
        Map<String, String> authority = AUTHORITY_CUES.getOrDefault(memberState, AUTHORITY_CUES.get("DE"));
        Instant now = Instant.now();
        Map<String, Object> payload = buildPackPayload(entries, packType, authority, tenantId, now);

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("packType", packType);
            out.put("entryCount", entries.size());
            out.put("artifactCount", payload.get("artifactCount"));
            out.put("memberState", authority.get("memberState"));
            out.put("cue", "Supervisory pack generate dry-run — set dryRun:false to persist");
            return out;
        }

        DoraSupervisoryPackEntity row = persistGeneratedPack(tenantId, packType, authority, payload, now);
        recordRun(tenantId, "generate-" + packType, false, 0, 1,
                "packs=1 entries=" + entries.size(), actor);
        auditService.record("DORA_SUPERVISORY_PACK_GENERATE", actor, "DoraSupervisoryPack", packType,
                "generated=1 entries=" + entries.size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", false);
        out.put("packType", packType);
        out.put("generated", 1);
        out.put("items", List.of(packView(row)));
        out.put("cue", "DORA supervisory pack generated (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> exportPack(UUID packId, UUID tenantId) {
        DoraSupervisoryPackEntity p = requirePack(packId, tenantId);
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
        DoraSupervisoryPackEntity p = requirePack(packId, tenantId);

        String channel = body != null && body.get("channel") != null
                ? String.valueOf(body.get("channel")) : "sneakernet-attachment";
        Instant deliveredAt = Instant.now();
        String detail = "channel=" + channel + "; authority="
                + nullToEmpty(p.getAuthorityName())
                + "; memberState=" + nullToEmpty(p.getMemberState())
                + "; dryRun=" + dryRun + " (no live ESMA/ECB submit / no email MTA)";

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
            auditService.record("DORA_SUPERVISORY_PACK_DELIVER", actor, "DoraSupervisoryPack",
                    p.getId().toString(), detail, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packId", p.getId().toString());
        out.put("dryRun", dryRun);
        out.put("delivered", !dryRun);
        out.put("channel", channel);
        out.put("detail", detail);
        out.put("cue", dryRun
                ? "Delivery dry-run — set dryRun:false to mark DELIVERED (no live ESMA/ECB submit)"
                : "DORA supervisory pack marked DELIVERED — sneakernet/export channel only (" + CUE + ")");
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

        Map<String, Object> generate = dryRun
                ? generatePack(Map.of("packType", "FULL", "dryRun", true), tenantId, actor)
                : generatePack(Map.of("packType", "FULL", "dryRun", false), tenantId, actor);

        int generated = dryRun ? 0
                : (generate.get("generated") instanceof Number n ? n.intValue() : 0);

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun,
                sync.get("upserted") instanceof Number n ? n.intValue() : 0,
                generated,
                "entries=" + entriesFor(tenantId).size(), actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("packsUpserted", sync.get("upserted"));
        out.put("entriesEnsured", sync.get("entriesEnsured"));
        out.put("packsGenerated", generated);
        out.put("generate", generate);
        out.put("readiness", dryRun ? Map.of("cue", "dry-run — evaluate after commit") : readiness(tenantId));
        out.put("cue", dryRun
                ? "Would sync supervisory packs + generate FULL pack from RoI"
                : "DORA supervisory pull-mapped complete (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> sealPack(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        SignedEvidenceCapsuleService capsuleService = capsuleServiceProvider.getIfAvailable();
        if (capsuleService == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("skipped", true);
            out.put("reason", "SignedEvidenceCapsuleService unavailable");
            out.put("cue", CUE);
            return out;
        }

        UUID packId = parseUuid(body, "packId");
        Map<String, Object> sealBody = new LinkedHashMap<>();
        sealBody.put("capsuleType", "DORA");
        sealBody.put("dryRun", dryRun);
        if (packId != null) {
            DoraSupervisoryPackEntity p = requirePack(packId, tenantId);
            Map<String, Object> inline = parseJson(p.getPayloadJson());
            inline.put("supervisoryPackId", p.getId().toString());
            inline.put("packType", p.getPackType());
            sealBody.put("payload", inline);
            sealBody.put("sourceId", p.getId().toString());
        }

        capsuleService.ensureKey(tenantId, actor);
        Map<String, Object> sealed = capsuleService.seal(sealBody, tenantId, actor);
        if (!dryRun) {
            auditService.record("DORA_SUPERVISORY_PACK_SEAL", actor, "DoraSupervisoryPack",
                    packId == null ? null : packId.toString(), "sealed=true", tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>(sealed);
        out.put("cue", dryRun
                ? "Seal dry-run — set dryRun:false to persist DORA evidence capsule"
                : "DORA supervisory pack sealed via Wave 137 capsule (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<DoraRoiEntryEntity> entries = entriesFor(tenantId);
        int total = entries.size();
        int withReadyPack = 0;
        Instant now = Instant.now();

        List<DoraSupervisoryPackEntity> readyPacks = packsFor(tenantId).stream()
                .filter(p -> "READY".equals(p.getStatus()) || "EXPORTED".equals(p.getStatus())
                        || "DELIVERED".equals(p.getStatus()))
                .toList();
        boolean hasFull = readyPacks.stream().anyMatch(p -> "FULL".equals(p.getPackType()));
        boolean hasRegister = readyPacks.stream().anyMatch(p -> "ROI_REGISTER".equals(p.getPackType()));

        int gapCount = 0;
        for (DoraRoiEntryEntity e : entries) {
            gapCount += detectGaps(e, now).size();
        }

        if (hasFull || (hasRegister && !entries.isEmpty())) {
            withReadyPack = total;
        } else if (!readyPacks.isEmpty() && total > 0) {
            withReadyPack = Math.max(1, total / 2);
        }

        double score = total == 0 ? 0.0
                : Math.round(100.0 * withReadyPack / total * 10.0) / 10.0;
        long packsReady = packRepository.countByStatus("READY")
                + packRepository.countByStatus("EXPORTED")
                + packRepository.countByStatus("DELIVERED");

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("roiEntries", total);
        out.put("entriesWithReadyPack", withReadyPack);
        out.put("gapCount", gapCount);
        out.put("packsReady", packsReady);
        out.put("packsTotal", packsFor(tenantId).size());
        out.put("hasFullPack", hasFull);
        out.put("wave", 152);
        out.put("cue", CUE);
        return out;
    }

    // --- pack building ---

    private Map<String, Object> buildPackPayload(List<DoraRoiEntryEntity> entries, String packType,
                                                  Map<String, String> authority, UUID tenantId,
                                                  Instant now) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("wave", 152);
        payload.put("packType", packType);
        payload.put("generatedAt", now.toString());
        payload.put("authorityName", authority.get("authorityName"));
        payload.put("memberState", authority.get("memberState"));
        payload.put("exportChannel", "sneakernet-or-email-attachment");
        payload.put("notLiveFiling", true);
        payload.put("format", "CSV-ish-JSON");

        int artifactCount = 0;
        if ("ROI_REGISTER".equals(packType) || "FULL".equals(packType)) {
            Map<String, Object> register = buildRegisterExport(entries, now);
            payload.put("register", register);
            artifactCount += 1;
        }
        if ("GAP_SUMMARY".equals(packType) || "FULL".equals(packType)) {
            Map<String, Object> gaps = buildGapSummary(entries, now);
            payload.put("gapSummary", gaps);
            artifactCount += 1;
        }
        if ("FULL".equals(packType)) {
            payload.put("sealCue", "Optional Wave 137 DORA capsule seal for offline audit bundle");
            artifactCount += 1;
        }
        if ("TLPT".equals(packType)) {
            payload.put("tlpt", buildTlptPayload(entries, authority, now, tenantId));
            artifactCount += 1;
        }
        if ("ICT_INCIDENT".equals(packType)) {
            payload.put("ictIncident", buildIctIncidentPayload(entries, authority, now, tenantId));
            artifactCount += 1;
        }
        if (doraRoiService != null && ("FULL".equals(packType) || "GAP_SUMMARY".equals(packType)
                || "TLPT".equals(packType) || "ICT_INCIDENT".equals(packType))) {
            payload.put("concentration", doraRoiService.concentration(tenantId));
            artifactCount += 1;
        }
        payload.put("entryCount", entries.size());
        payload.put("artifactCount", artifactCount);
        payload.put("cue", CUE);
        return payload;
    }

    private Map<String, Object> buildRegisterExport(List<DoraRoiEntryEntity> entries, Instant now) {
        Map<String, Object> export = new LinkedHashMap<>();
        export.put("format", "CSV-ish-JSON");
        export.put("generatedAt", now.toString());
        List<String> columns = List.of(
                "providerName", "serviceName", "functionType", "ictServiceType",
                "dataLocation", "contractEnd", "exitPlanPresent", "substitutability",
                "riskRating", "status", "applicationBound", "gapCount");
        export.put("columns", columns);
        List<Map<String, Object>> rows = new ArrayList<>();
        for (DoraRoiEntryEntity e : entries) {
            List<Map<String, Object>> gaps = detectGaps(e, now);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("providerName", e.getProviderName());
            row.put("serviceName", e.getServiceName());
            row.put("functionType", e.getFunctionType());
            row.put("ictServiceType", e.getIctServiceType());
            row.put("dataLocation", e.getDataLocation());
            row.put("contractEnd", e.getContractEnd() == null ? null : e.getContractEnd().toString());
            row.put("exitPlanPresent", e.isExitPlanPresent());
            row.put("substitutability", e.getSubstitutability());
            row.put("riskRating", e.getRiskRating());
            row.put("status", e.getStatus());
            row.put("applicationBound", e.getApplicationId() != null);
            row.put("gapCount", gaps.size());
            row.put("gaps", gaps);
            rows.add(row);
        }
        export.put("rows", rows);
        export.put("rowCount", rows.size());
        return export;
    }

    private Map<String, Object> buildGapSummary(List<DoraRoiEntryEntity> entries, Instant now) {
        List<Map<String, Object>> allGaps = new ArrayList<>();
        List<Map<String, Object>> flagged = new ArrayList<>();
        for (DoraRoiEntryEntity e : entries) {
            List<Map<String, Object>> gaps = detectGaps(e, now);
            if (!gaps.isEmpty()) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("remoteId", e.getRemoteId());
                f.put("providerName", e.getProviderName());
                f.put("gaps", gaps);
                flagged.add(f);
                allGaps.addAll(gaps);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("flaggedEntries", flagged.size());
        out.put("gapCount", allGaps.size());
        out.put("items", flagged.subList(0, Math.min(20, flagged.size())));
        out.put("evaluatedAt", now.toString());
        return out;
    }

    private List<Map<String, Object>> detectGaps(DoraRoiEntryEntity e, Instant now) {
        List<Map<String, Object>> gaps = new ArrayList<>();
        if ("CRITICAL".equals(e.getFunctionType()) && !e.isExitPlanPresent()) {
            gaps.add(gap("CRITICAL_NO_EXIT_PLAN", "CRITICAL function without exit plan", "HIGH"));
        }
        if (e.getContractEnd() != null && e.getContractEnd().isBefore(now)) {
            gaps.add(gap("EXPIRED_CONTRACT", "Contract end date has passed", "HIGH"));
        }
        if ("HIGH".equals(e.getRiskRating()) && "LOW".equals(e.getSubstitutability())) {
            gaps.add(gap("HIGH_RISK_LOW_SUBSTITUTABILITY",
                    "HIGH risk rating with LOW substitutability — concentration risk", "MEDIUM"));
        }
        if ("CRITICAL".equals(e.getRiskRating()) && "LOW".equals(e.getSubstitutability())) {
            gaps.add(gap("CRITICAL_RISK_LOW_SUBSTITUTABILITY",
                    "CRITICAL risk rating with LOW substitutability — severe concentration risk", "CRITICAL"));
        }
        return gaps;
    }

    private Map<String, Object> gap(String code, String message, String severity) {
        Map<String, Object> g = new LinkedHashMap<>();
        g.put("code", code);
        g.put("message", message);
        g.put("severity", severity);
        return g;
    }

    // --- persistence ---

    private DoraSupervisoryPackEntity persistGeneratedPack(UUID tenantId, String packType,
                                                           Map<String, String> authority,
                                                           Map<String, Object> payload, Instant now) {
        String remoteId = "dora-sup-" + packType.toLowerCase(Locale.ROOT) + "-"
                + authority.get("memberState").toLowerCase(Locale.ROOT);

        DoraSupervisoryPackEntity row = packRepository.findByTenantIdAndRemoteId(tenantId, remoteId)
                .or(() -> packRepository.findByRemoteId(remoteId))
                .orElseGet(DoraSupervisoryPackEntity::new);
        if (row.getId() == null) {
            row.setId(UUID.randomUUID());
            row.setRemoteId(remoteId);
            row.setCreatedAt(now);
        }
        row.setTenantId(tenantId);
        row.setPackType(packType);
        row.setTitle("DORA RoI " + packType + " — " + authority.get("authorityName"));
        row.setStatus("READY");
        row.setAuthorityName(authority.get("authorityName"));
        row.setMemberState(authority.get("memberState"));
        row.setSource("GENERATED");

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("packType", packType);
        summary.put("entryCount", payload.get("entryCount"));
        summary.put("artifactCount", payload.get("artifactCount"));
        summary.put("authorityName", row.getAuthorityName());
        summary.put("memberState", row.getMemberState());
        summary.put("generatedAt", now.toString());
        if (payload.get("gapSummary") instanceof Map<?, ?> gs) {
            summary.put("gapCount", gs.get("gapCount"));
        }
        row.setSummaryJson(toJson(summary));
        row.setPayloadJson(toJson(payload));
        row.setUpdatedAt(now);
        return packRepository.save(row);
    }

    private DoraSupervisoryPackEntity upsertPack(UUID tenantId, Map<String, Object> seed, String source) {
        String remoteId = String.valueOf(seed.get("remoteId"));
        DoraSupervisoryPackEntity e = packRepository.findByTenantIdAndRemoteId(tenantId, remoteId)
                .or(() -> packRepository.findByRemoteId(remoteId))
                .orElseGet(DoraSupervisoryPackEntity::new);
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
        e.setUpdatedAt(Instant.now());
        return packRepository.save(e);
    }

    private List<Map<String, Object>> seedPacks() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(seedRow("dora-sup-lab-de-register", "Lab DE RoI register shell",
                "ROI_REGISTER", "DRAFT", "BaFin/ECB (lab cue)", "DE"));
        out.add(seedRow("dora-sup-lab-fr-gaps", "Lab FR gap summary shell",
                "GAP_SUMMARY", "DRAFT", "ACPR (lab cue)", "FR"));
        out.add(seedRow("dora-sup-lab-nl-full", "Lab NL full supervisory shell",
                "FULL", "DRAFT", "DNB (lab cue)", "NL"));
        out.add(seedRow("dora-sup-lab-de-tlpt", "Lab DE TLPT campaign shell",
                "TLPT", "DRAFT", "BaFin/ECB (lab cue)", "DE"));
        out.add(seedRow("dora-sup-lab-fr-ict-incident", "Lab FR ICT incident dossier shell",
                "ICT_INCIDENT", "DRAFT", "ACPR (lab cue)", "FR"));
        return out;
    }

    private Map<String, Object> buildTlptPayload(List<DoraRoiEntryEntity> entries,
                                                  Map<String, String> authority, Instant now,
                                                  UUID tenantId) {
        Map<String, Object> tlpt = new LinkedHashMap<>();
        tlpt.put("campaignName", "Lab TLPT campaign — " + authority.get("memberState"));
        tlpt.put("scope", "Critical ICT third-party providers from RoI");
        tlpt.put("windowStart", now.minusSeconds(86400 * 30).toString());
        tlpt.put("windowEnd", now.plusSeconds(86400 * 60).toString());
        tlpt.put("status", "LAB");
        tlpt.put("providerCount", entries.size());
        tlpt.put("notLiveFiling", true);
        tlpt.put("cue", "TLPT campaign shell — not ESMA/ECB live filing");
        if (doraRoiService != null) {
            tlpt.put("concentrationExcerpt", doraRoiService.concentration(tenantId));
        }
        return tlpt;
    }

    private Map<String, Object> buildIctIncidentPayload(List<DoraRoiEntryEntity> entries,
                                                         Map<String, String> authority, Instant now,
                                                         UUID tenantId) {
        Map<String, Object> incident = new LinkedHashMap<>();
        incident.put("severity", "SIGNIFICANT");
        incident.put("detectedAt", now.minusSeconds(3600 * 4).toString());
        incident.put("reportedAt", now.toString());
        incident.put("timelineCues", List.of(
                Map.of("phase", "detection", "at", now.minusSeconds(3600 * 4).toString()),
                Map.of("phase", "triage", "at", now.minusSeconds(3600 * 2).toString()),
                Map.of("phase", "reporting", "at", now.toString())));
        List<Map<String, Object>> providers = new ArrayList<>();
        for (DoraRoiEntryEntity e : entries.subList(0, Math.min(5, entries.size()))) {
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("providerName", e.getProviderName());
            p.put("serviceName", e.getServiceName());
            p.put("riskRating", e.getRiskRating());
            providers.add(p);
        }
        incident.put("providersFromRoi", providers);
        incident.put("notLiveFiling", true);
        incident.put("cue", "ICT incident dossier shell — not ESMA/ECB live filing");
        if (doraRoiService != null) {
            incident.put("concentrationExcerpt", doraRoiService.concentration(tenantId));
        }
        return incident;
    }

    private Map<String, Object> seedRow(String remoteId, String title, String packType,
                                        String status, String authorityName, String memberState) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("remoteId", remoteId);
        row.put("title", title);
        row.put("packType", packType);
        row.put("status", status);
        row.put("authorityName", authorityName);
        row.put("memberState", memberState);
        return row;
    }

    // --- views / helpers ---

    private DoraSupervisoryPackEntity requirePack(UUID packId, UUID tenantId) {
        DoraSupervisoryPackEntity p = packRepository.findById(packId)
                .orElseThrow(() -> new IllegalArgumentException("DORA supervisory pack not found"));
        if (tenantId != null && p.getTenantId() != null && !tenantId.equals(p.getTenantId())) {
            throw new IllegalArgumentException("DORA supervisory pack not found");
        }
        return p;
    }

    private List<DoraSupervisoryPackEntity> packsFor(UUID tenantId) {
        if (tenantId == null) return packRepository.findAllByOrderByCreatedAtDesc();
        List<DoraSupervisoryPackEntity> t = packRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return packRepository.findAllByOrderByCreatedAtDesc();
    }

    private List<DoraRoiEntryEntity> entriesFor(UUID tenantId) {
        if (tenantId == null) return entryRepository.findAllByOrderByProviderNameAsc();
        List<DoraRoiEntryEntity> t = entryRepository.findByTenantIdOrderByProviderNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return entryRepository.findAllByOrderByProviderNameAsc();
    }

    private String pickMemberState(UUID tenantId, List<DoraRoiEntryEntity> entries) {
        if (tenantId != null) {
            int hash = Math.abs(tenantId.hashCode() % 3);
            return switch (hash) {
                case 1 -> "FR";
                case 2 -> "NL";
                default -> "DE";
            };
        }
        if (!entries.isEmpty() && entries.get(0).getRemoteId() != null) {
            int hash = Math.abs(entries.get(0).getRemoteId().hashCode() % 3);
            return switch (hash) {
                case 1 -> "FR";
                case 2 -> "NL";
                default -> "DE";
            };
        }
        return "DE";
    }

    private Map<String, Object> packView(DoraSupervisoryPackEntity p) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", p.getId().toString());
        out.put("remoteId", p.getRemoteId());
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
        List<DoraSupervisoryPackSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (DoraSupervisoryPackSyncRunEntity r : runs) {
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
        DoraSupervisoryPackSyncRunEntity run = new DoraSupervisoryPackSyncRunEntity();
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
