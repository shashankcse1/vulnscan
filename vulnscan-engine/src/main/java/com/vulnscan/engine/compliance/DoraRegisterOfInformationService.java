package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.DoraRoiEntryEntity;
import com.vulnscan.core.entity.DoraRoiPackEntity;
import com.vulnscan.core.entity.DoraRoiSyncRunEntity;
import com.vulnscan.core.entity.MsspCustomerEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.DoraRoiEntryRepository;
import com.vulnscan.core.repository.DoraRoiPackRepository;
import com.vulnscan.core.repository.DoraRoiSyncRunRepository;
import com.vulnscan.core.repository.MsspCustomerRepository;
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
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 134 — DORA Register of Information (RoI) lite for financial-entity ICT third-party register.
 * Not ESMA/ECB supervisory filing SaaS / not full GRC / not complete DORA RTS spreadsheet product.
 */
@Service
public class DoraRegisterOfInformationService {

    public static final String CUE =
            "DORA RoI lite — not ESMA/ECB supervisory filing SaaS / not full GRC / not complete DORA RTS spreadsheet";

    private final DoraRoiEntryRepository entryRepository;
    private final DoraRoiPackRepository packRepository;
    private final DoraRoiSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final MsspCustomerRepository msspCustomerRepository;
    private final CraProductRepository craProductRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    /** Wave 302 — in-memory Prowler concentration cues (no Flyway). */
    private final ConcurrentHashMap<String, List<Map<String, Object>>> prowlerCues = new ConcurrentHashMap<>();

    public DoraRegisterOfInformationService(DoraRoiEntryRepository entryRepository,
                                              DoraRoiPackRepository packRepository,
                                              DoraRoiSyncRunRepository syncRunRepository,
                                              ApplicationRepository applicationRepository,
                                              MsspCustomerRepository msspCustomerRepository,
                                              @Autowired(required = false) CraProductRepository craProductRepository,
                                              AuditService auditService) {
        this.entryRepository = entryRepository;
        this.packRepository = packRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.msspCustomerRepository = msspCustomerRepository;
        this.craProductRepository = craProductRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listEntries(UUID tenantId, String q, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (DoraRoiEntryEntity e : entriesFor(tenantId)) {
            if (st != null && !st.equals(e.getStatus())) continue;
            if (needle != null) {
                String hay = (e.getProviderName() + " " + e.getServiceName() + " "
                        + e.getRemoteId() + " " + nullToEmpty(e.getFunctionType()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(entryView(e));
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
        List<DoraRoiEntryEntity> entries = entriesFor(tenantId);
        Map<String, Integer> byFunction = new LinkedHashMap<>();
        Map<String, Integer> byRisk = new LinkedHashMap<>();
        int exitPlanGaps = 0, bound = 0, active = 0;
        Instant now = Instant.now();
        for (DoraRoiEntryEntity e : entries) {
            byFunction.merge(nullToEmpty(e.getFunctionType()), 1, Integer::sum);
            byRisk.merge(nullToEmpty(e.getRiskRating()), 1, Integer::sum);
            if ("ACTIVE".equals(e.getStatus())) active++;
            if (e.getApplicationId() != null) bound++;
            for (Map<String, Object> gap : detectGaps(e, now)) {
                if ("CRITICAL_NO_EXIT_PLAN".equals(gap.get("code"))) exitPlanGaps++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entries", entries.size());
        out.put("active", active);
        out.put("bound", bound);
        out.put("byFunctionType", byFunction);
        out.put("byRiskRating", byRisk);
        out.put("exitPlanGaps", exitPlanGaps);
        out.put("packs", packsFor(tenantId).size());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 134);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncEntries(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        List<Map<String, Object>> candidates = seedEntries(limit, tenantId);
        String mode = forceSeed ? "roi-forceSeed" : "roi-seed";

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(entryView(upsertEntry(tenantId, c, "SEED")));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("DORA_ROI_SYNC", actor, "DoraRoiEntry", null,
                "upserted=" + (dryRun ? 0 : upserted.size()), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "DORA RoI sync dry-run — set dryRun:false; forceSeed for lab ICT providers"
                : "DORA RoI ICT providers seeded (lab catalog; " + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID entryId, Map<String, Object> body, UUID tenantId, String actor) {
        DoraRoiEntryEntity e = entryRepository.findById(entryId)
                .orElseThrow(() -> new IllegalArgumentException("DORA RoI entry not found"));
        boolean autoCreate = body == null || body.get("autoCreate") == null
                || Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        UUID applicationId;
        if (body != null && body.get("applicationId") != null
                && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
            if (applicationRepository.findById(applicationId).isEmpty()) {
                throw new IllegalArgumentException("Application not found");
            }
        } else if (autoCreate) {
            applicationId = findOrCreateApp("dora-" + e.getRemoteId(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setStatus("ACTIVE");
        e.setUpdatedAt(Instant.now());
        entryRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, e.getRemoteId(), actor);
        auditService.record("DORA_ROI_BOUND", actor, "DoraRoiEntry", e.getId().toString(),
                applicationId.toString(), tenantId);

        Map<String, Object> out = entryView(e);
        out.put("bound", true);
        out.put("cue", "DORA RoI entry bound to local application");
        return out;
    }

    @Transactional
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        UUID entryFilter = null;
        if (body != null && body.get("entryId") != null
                && !String.valueOf(body.get("entryId")).isBlank()) {
            entryFilter = UUID.fromString(String.valueOf(body.get("entryId")));
        }

        Instant now = Instant.now();
        int evaluated = 0;
        List<Map<String, Object>> allGaps = new ArrayList<>();
        List<Map<String, Object>> flagged = new ArrayList<>();

        for (DoraRoiEntryEntity e : entriesFor(tenantId)) {
            if (entryFilter != null && !entryFilter.equals(e.getId())) continue;
            List<Map<String, Object>> gaps = detectGaps(e, now);
            evaluated++;
            if (!gaps.isEmpty()) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("entryId", e.getId().toString());
                f.put("remoteId", e.getRemoteId());
                f.put("providerName", e.getProviderName());
                f.put("gaps", gaps);
                flagged.add(f);
                allGaps.addAll(gaps);
            }
            if (e.getContractEnd() != null && e.getContractEnd().isBefore(now) && !"EXPIRED".equals(e.getStatus())) {
                e.setStatus("EXPIRED");
                e.setUpdatedAt(now);
                entryRepository.save(e);
            }
        }

        recordRun(tenantId, "evaluate", false, 0, evaluated, 0,
                "gaps=" + allGaps.size(), actor);
        auditService.record("DORA_ROI_EVALUATE", actor, "DoraRoiEntry", null,
                "evaluated=" + evaluated + " gaps=" + allGaps.size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evaluated", evaluated);
        out.put("flagged", flagged.size());
        out.put("gapCount", allGaps.size());
        out.put("items", flagged.subList(0, Math.min(20, flagged.size())));
        out.put("cue", "Heuristic gap flags: CRITICAL without exit plan, expired contract, HIGH risk + LOW substitutability (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> generatePack(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String title = body == null || body.get("title") == null
                ? "DORA ICT Third-Party Register" : String.valueOf(body.get("title"));

        List<DoraRoiEntryEntity> entries = entriesFor(tenantId);
        if (entries.isEmpty()) {
            throw new IllegalArgumentException("No DORA RoI entries — sync first");
        }

        Instant now = Instant.now();
        Map<String, Object> export = buildRegisterExport(entries, tenantId, now);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("entryCount", entries.size());
        if (dryRun) {
            out.put("preview", Map.of(
                    "title", title,
                    "rowCount", export.get("rowCount"),
                    "columns", export.get("columns")));
            out.put("cue", "Would generate DORA RoI register export pack");
            return out;
        }

        DoraRoiPackEntity pack = new DoraRoiPackEntity();
        pack.setId(UUID.randomUUID());
        pack.setTenantId(tenantId);
        pack.setTitle(title);
        pack.setStatus("READY");
        pack.setEntryCount(entries.size());
        try {
            pack.setExportJson(mapper.writeValueAsString(export));
        } catch (Exception ignored) {
        }
        pack.setGeneratedAt(now);
        pack.setSource("GENERATED");
        pack.setCreatedAt(now);
        packRepository.save(pack);

        recordRun(tenantId, "pack-generate", false, 0, entries.size(), 0, title, actor);
        auditService.record("DORA_ROI_PACK_GENERATE", actor, "DoraRoiPack", pack.getId().toString(),
                "entries=" + entries.size(), tenantId);

        out.put("generated", 1);
        out.put("pack", packView(pack));
        out.put("cue", "DORA RoI register export pack generated (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPacks(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        for (DoraRoiPackEntity p : packsFor(tenantId)) {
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
    public Map<String, Object> exportPack(UUID packId, UUID tenantId) {
        DoraRoiPackEntity pack = packRepository.findById(packId)
                .orElseThrow(() -> new IllegalArgumentException("DORA RoI pack not found"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", pack.getId().toString());
        out.put("title", pack.getTitle());
        out.put("status", pack.getStatus());
        out.put("entryCount", pack.getEntryCount());
        out.put("generatedAt", pack.getGeneratedAt() == null ? null : pack.getGeneratedAt().toString());
        if (pack.getExportJson() != null && !pack.getExportJson().isBlank()) {
            try {
                out.put("export", mapper.readValue(pack.getExportJson(), Map.class));
            } catch (Exception ex) {
                out.put("exportRaw", pack.getExportJson());
            }
        }
        out.put("cue", "Auditor CSV-ish JSON register export — " + CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<DoraRoiEntryEntity> entries = entriesFor(tenantId);
        Instant now = Instant.now();
        int total = entries.size();
        int clean = 0;
        List<Map<String, Object>> gaps = new ArrayList<>();

        for (DoraRoiEntryEntity e : entries) {
            List<Map<String, Object>> entryGaps = detectGaps(e, now);
            if (entryGaps.isEmpty()) {
                clean++;
            } else {
                for (Map<String, Object> g : entryGaps) {
                    Map<String, Object> gap = new LinkedHashMap<>(g);
                    gap.put("remoteId", e.getRemoteId());
                    gap.put("providerName", e.getProviderName());
                    gaps.add(gap);
                }
            }
        }

        double score = total == 0 ? 0.0 : Math.round(100.0 * clean / total * 10.0) / 10.0;
        int bound = 0;
        for (DoraRoiEntryEntity e : entries) {
            if (e.getApplicationId() != null) bound++;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("entriesTotal", total);
        out.put("entriesClean", clean);
        out.put("entriesBound", bound);
        out.put("packs", packsFor(tenantId).size());
        out.put("gaps", gaps.subList(0, Math.min(20, gaps.size())));
        out.put("gapCount", gaps.size());
        out.put("linkedCues", linkedCues(tenantId));
        out.put("cue", CUE);
        return out;
    }

    /** Wave 281 — ICT third-party concentration board grouped by provider (not ESMA filing). */
    @Transactional(readOnly = true)
    public Map<String, Object> concentration(UUID tenantId) {
        List<DoraRoiEntryEntity> entries = entriesFor(tenantId);
        Map<String, List<DoraRoiEntryEntity>> byProvider = new LinkedHashMap<>();
        for (DoraRoiEntryEntity e : entries) {
            String pn = nullToEmpty(e.getProviderName());
            byProvider.computeIfAbsent(pn, k -> new ArrayList<>()).add(e);
        }

        List<Map<String, Object>> providers = new ArrayList<>();
        int totalExitPlanGaps = 0;
        int totalLowSubst = 0;
        for (Map.Entry<String, List<DoraRoiEntryEntity>> group : byProvider.entrySet()) {
            List<DoraRoiEntryEntity> list = group.getValue();
            int criticalCount = 0, highCount = 0, exitPlanGaps = 0, lowSubst = 0;
            for (DoraRoiEntryEntity e : list) {
                if ("CRITICAL".equals(e.getFunctionType()) || "CRITICAL".equals(e.getRiskRating())) {
                    criticalCount++;
                }
                if ("HIGH".equals(e.getRiskRating()) || "IMPORTANT".equals(e.getFunctionType())) {
                    highCount++;
                }
                if (!e.isExitPlanPresent()) {
                    exitPlanGaps++;
                    totalExitPlanGaps++;
                }
                if ("LOW".equals(e.getSubstitutability())) {
                    lowSubst++;
                    totalLowSubst++;
                }
            }
            double score = criticalCount * 5.0 + highCount * 3.0 + exitPlanGaps * 4.0 + lowSubst * 2.0
                    + list.size();
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("providerName", group.getKey());
            p.put("entryCount", list.size());
            p.put("criticalCount", criticalCount);
            p.put("highCount", highCount);
            p.put("exitPlanGaps", exitPlanGaps);
            p.put("lowSubstitutability", lowSubst);
            p.put("concentrationScore", Math.round(score * 10.0) / 10.0);
            providers.add(p);
        }
        providers.sort((a, b) -> Double.compare(
                ((Number) b.get("concentrationScore")).doubleValue(),
                ((Number) a.get("concentrationScore")).doubleValue()));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("providerCount", providers.size());
        out.put("entryCount", entries.size());
        out.put("exitPlanGaps", totalExitPlanGaps);
        out.put("lowSubstitutability", totalLowSubst);
        out.put("providers", providers);
        List<Map<String, Object>> cues = prowlerCues.getOrDefault(tenantKey(tenantId), List.of());
        if (!cues.isEmpty()) {
            out.put("prowlerEvidence", cues);
            out.put("boostedProviders", cues.stream().map(c -> c.get("providerName")).toList());
            // Soft-boost concentrationScore for matching providers
            for (Map<String, Object> p : providers) {
                String name = String.valueOf(p.get("providerName")).toUpperCase(Locale.ROOT);
                for (Map<String, Object> cue : cues) {
                    String cueName = String.valueOf(cue.get("providerName")).toUpperCase(Locale.ROOT);
                    if (name.contains(cueName) || cueName.contains(name) || name.equals(cueName)
                            || ("AWS".equals(cueName) && name.contains("AMAZON"))
                            || ("AZURE".equals(cueName) && name.contains("MICROSOFT"))
                            || ("GCP".equals(cueName) && name.contains("GOOGLE"))) {
                        double score = ((Number) p.get("concentrationScore")).doubleValue()
                                + ((Number) cue.getOrDefault("failedCheckCount", 0)).doubleValue() * 0.5;
                        p.put("concentrationScore", Math.round(score * 10.0) / 10.0);
                        p.put("prowlerBoost", true);
                    }
                }
            }
            providers.sort((a, b) -> Double.compare(
                    ((Number) b.get("concentrationScore")).doubleValue(),
                    ((Number) a.get("concentrationScore")).doubleValue()));
        }
        out.put("wave", cues.isEmpty() ? 281 : 302);
        out.put("cue", "DORA ICT concentration board lite — not ESMA/ECB supervisory filing SaaS");
        return out;
    }

    /** Wave 302 — apply Prowler CSPM fail cues as concentration overlay. */
    public void applyProwlerConcentrationCues(List<Map<String, Object>> mappings, UUID tenantId, String actor) {
        if (mappings == null) mappings = List.of();
        prowlerCues.put(tenantKey(tenantId), new ArrayList<>(mappings));
        auditService.record("DORA_PROWLER_CONCENTRATION_CUES", actor, "DoraRoi", null,
                "providers=" + mappings.size(), tenantId);
    }

    private static String tenantKey(UUID tenantId) {
        return tenantId == null ? "_global" : tenantId.toString();
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> sync = syncEntries(
                Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);

        int bound = 0;
        if (!dryRun) {
            for (DoraRoiEntryEntity e : entriesFor(tenantId)) {
                if (e.getApplicationId() == null) {
                    bind(e.getId(), Map.of("autoCreate", true), tenantId, actor);
                    bound++;
                }
            }
            evaluate(Map.of(), tenantId, actor);
        }

        Map<String, Object> generate = generatePack(
                Map.of("dryRun", dryRun), tenantId, actor);

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, (Integer) sync.get("upserted"), entriesFor(tenantId).size(), bound, null, actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("entriesUpserted", sync.get("upserted"));
        out.put("bound", bound);
        out.put("packsGenerated", generate.get("generated"));
        out.put("readiness", dryRun ? Map.of("cue", "dry-run — evaluate after commit") : readiness(tenantId));
        out.put("cue", dryRun
                ? "Would sync+evaluate+generate DORA RoI register pack"
                : "DORA RoI pull-mapped complete (" + CUE + ")");
        return out;
    }

    private List<Map<String, Object>> detectGaps(DoraRoiEntryEntity e, Instant now) {
        List<Map<String, Object>> gaps = new ArrayList<>();
        if ("CRITICAL".equals(e.getFunctionType()) && !e.isExitPlanPresent()) {
            gaps.add(gap("CRITICAL_NO_EXIT_PLAN", "CRITICAL function without exit plan",
                    "HIGH", e.getRemoteId()));
        }
        if (e.getContractEnd() != null && e.getContractEnd().isBefore(now)) {
            gaps.add(gap("EXPIRED_CONTRACT", "Contract end date has passed",
                    "HIGH", e.getRemoteId()));
        }
        if ("HIGH".equals(e.getRiskRating()) && "LOW".equals(e.getSubstitutability())) {
            gaps.add(gap("HIGH_RISK_LOW_SUBSTITUTABILITY",
                    "HIGH risk rating with LOW substitutability — concentration risk",
                    "MEDIUM", e.getRemoteId()));
        }
        if ("CRITICAL".equals(e.getRiskRating()) && "LOW".equals(e.getSubstitutability())) {
            gaps.add(gap("CRITICAL_RISK_LOW_SUBSTITUTABILITY",
                    "CRITICAL risk rating with LOW substitutability — severe concentration risk",
                    "CRITICAL", e.getRemoteId()));
        }
        return gaps;
    }

    private Map<String, Object> gap(String code, String message, String severity, String remoteId) {
        Map<String, Object> g = new LinkedHashMap<>();
        g.put("code", code);
        g.put("message", message);
        g.put("severity", severity);
        g.put("remoteId", remoteId);
        return g;
    }

    private Map<String, Object> buildRegisterExport(List<DoraRoiEntryEntity> entries,
                                                     UUID tenantId, Instant now) {
        Map<String, Object> export = new LinkedHashMap<>();
        export.put("wave", 134);
        export.put("format", "CSV-ish-JSON");
        export.put("generatedAt", now.toString());
        export.put("cue", CUE);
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
        export.put("linkedCues", linkedCues(tenantId));
        return export;
    }

    private Map<String, Object> linkedCues(UUID tenantId) {
        Map<String, Object> cues = new LinkedHashMap<>();
        try {
            List<MsspCustomerEntity> mssp = msspCustomersFor(tenantId);
            if (!mssp.isEmpty()) {
                List<Map<String, Object>> msspCues = new ArrayList<>();
                for (MsspCustomerEntity c : mssp) {
                    if (msspCues.size() >= 3) break;
                    Map<String, Object> mc = new LinkedHashMap<>();
                    mc.put("remoteId", c.getRemoteId());
                    mc.put("name", c.getName());
                    mc.put("tier", c.getTier());
                    msspCues.add(mc);
                }
                cues.put("msspCustomers", msspCues);
            }
        } catch (Exception ignored) {
        }
        try {
            if (craProductRepository != null) {
                List<CraProductEntity> cra = craProductsFor(tenantId);
                if (!cra.isEmpty()) {
                    List<Map<String, Object>> craCues = new ArrayList<>();
                    for (CraProductEntity p : cra) {
                        if (craCues.size() >= 3) break;
                        Map<String, Object> cc = new LinkedHashMap<>();
                        cc.put("remoteId", p.getRemoteId());
                        cc.put("name", p.getName());
                        cc.put("productType", p.getProductType());
                        craCues.add(cc);
                    }
                    cues.put("craProducts", craCues);
                }
            }
        } catch (Exception ignored) {
        }
        if (cues.isEmpty()) {
            cues.put("note", "Optional Wave 127 CRA / Wave 132 MSSP linkage — sync those catalogs for cross-cues");
        }
        return cues;
    }

    private DoraRoiEntryEntity upsertEntry(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        DoraRoiEntryEntity e = (tenantId == null
                ? entryRepository.findByRemoteId(remoteId)
                : entryRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(DoraRoiEntryEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setProviderName(String.valueOf(c.get("providerName")));
        e.setServiceName(String.valueOf(c.get("serviceName")));
        e.setFunctionType(String.valueOf(c.get("functionType")));
        e.setIctServiceType(String.valueOf(c.get("ictServiceType")));
        e.setDataLocation(c.get("dataLocation") == null ? null : String.valueOf(c.get("dataLocation")));
        if (c.get("contractEndDays") instanceof Number n) {
            e.setContractEnd(Instant.now().plus(Duration.ofDays(n.longValue())));
        } else if (c.get("contractEnd") instanceof Instant inst) {
            e.setContractEnd(inst);
        }
        e.setExitPlanPresent(c.get("exitPlanPresent") != null
                && Boolean.parseBoolean(String.valueOf(c.get("exitPlanPresent"))));
        e.setSubstitutability(String.valueOf(c.get("substitutability")));
        e.setRiskRating(String.valueOf(c.get("riskRating")));
        if (c.get("msspCustomerId") instanceof UUID msspId) {
            e.setMsspCustomerId(msspId);
        } else if (c.get("msspRemoteId") != null) {
            resolveMsspLink(c.get("msspRemoteId"), tenantId).ifPresent(e::setMsspCustomerId);
        }
        e.setStatus(c.get("status") == null ? "ACTIVE" : String.valueOf(c.get("status")));
        e.setNotes(c.get("notes") == null ? null : String.valueOf(c.get("notes")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setUpdatedAt(Instant.now());
        return entryRepository.save(e);
    }

    private java.util.Optional<UUID> resolveMsspLink(Object msspRemoteId, UUID tenantId) {
        if (msspRemoteId == null || msspCustomerRepository == null) return java.util.Optional.empty();
        String rid = String.valueOf(msspRemoteId);
        for (MsspCustomerEntity c : msspCustomersFor(tenantId)) {
            if (rid.equals(c.getRemoteId())) return java.util.Optional.of(c.getId());
        }
        return java.util.Optional.empty();
    }

    private List<Map<String, Object>> seedEntries(int limit, UUID tenantId) {
        Object[][] rows = {
                {"aws-cloud", "Amazon Web Services", "EC2/S3/RDS Cloud Infrastructure", "CRITICAL", "CLOUD",
                        "EU-West-1", 730, false, "LOW", "CRITICAL", "ACTIVE",
                        "Primary cloud IaaS — no documented exit plan (DORA Art.28 concentration risk)"},
                {"crowdstrike-edr", "CrowdStrike", "Falcon Endpoint Detection & Response", "CRITICAL", "MANAGED",
                        "EU/US", 365, true, "MEDIUM", "HIGH", "ACTIVE",
                        "Managed EDR for workstation/server fleet — exit plan documented"},
                {"okta-idp", "Okta", "Identity Provider / SSO", "IMPORTANT", "SAAS",
                        "EU", 540, false, "MEDIUM", "MEDIUM", "ACTIVE",
                        "Corporate SSO and MFA — exit plan pending review"},
                {"payroll-saas", "Workday", "Payroll & HR SaaS", "IMPORTANT", "SAAS",
                        "EU", -90, false, "LOW", "HIGH", "ACTIVE",
                        "Payroll processing — expired contract, LOW substitutability"},
                {"datadog-observability", "Datadog", "Cloud Observability Platform", "OTHER", "SAAS",
                        "US/EU", 180, true, "HIGH", "LOW", "ACTIVE",
                        "Monitoring and APM — high substitutability, low risk"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("providerName", r[1]);
            m.put("serviceName", r[2]);
            m.put("functionType", r[3]);
            m.put("ictServiceType", r[4]);
            m.put("dataLocation", r[5]);
            m.put("contractEndDays", r[6]);
            m.put("exitPlanPresent", r[7]);
            m.put("substitutability", r[8]);
            m.put("riskRating", r[9]);
            m.put("status", r[10]);
            m.put("notes", r[11]);
            if ("acme-bank".equals(r[0]) || "crowdstrike-edr".equals(r[0])) {
                m.put("msspRemoteId", "acme-bank");
            }
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "dora-roi" : name.trim();
        for (ApplicationEntity a : applicationRepository.findAll()) {
            if (appName.equalsIgnoreCase(a.getName())
                    && (tenantId == null || a.getTenantId() == null || tenantId.equals(a.getTenantId()))) {
                return a;
            }
        }
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName(appName);
        app.setVersion("latest");
        app.setTenantId(tenantId);
        app.setCriticality(3);
        app.setCreatedAt(Instant.now());
        app.setOwners("dora-roi");
        return applicationRepository.save(app);
    }

    private List<DoraRoiEntryEntity> entriesFor(UUID tenantId) {
        if (tenantId == null) return entryRepository.findAllByOrderByProviderNameAsc();
        List<DoraRoiEntryEntity> t = entryRepository.findByTenantIdOrderByProviderNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return entryRepository.findAllByOrderByProviderNameAsc();
    }

    private List<DoraRoiPackEntity> packsFor(UUID tenantId) {
        if (tenantId == null) return packRepository.findAllByOrderByGeneratedAtDescCreatedAtDesc();
        List<DoraRoiPackEntity> t = packRepository.findByTenantIdOrderByGeneratedAtDescCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return packRepository.findAllByOrderByGeneratedAtDescCreatedAtDesc();
    }

    private List<MsspCustomerEntity> msspCustomersFor(UUID tenantId) {
        if (msspCustomerRepository == null) return List.of();
        if (tenantId == null) return msspCustomerRepository.findAll();
        List<MsspCustomerEntity> t = msspCustomerRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return msspCustomerRepository.findAll();
    }

    private List<CraProductEntity> craProductsFor(UUID tenantId) {
        if (craProductRepository == null) return List.of();
        if (tenantId == null) return craProductRepository.findAllByOrderByNameAsc();
        List<CraProductEntity> t = craProductRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return craProductRepository.findAllByOrderByNameAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<DoraRoiSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (DoraRoiSyncRunEntity r : runs) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun,
                           int upserted, int evaluated, int bound, String detail, String actor) {
        DoraRoiSyncRunEntity r = new DoraRoiSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setEvaluated(evaluated);
        r.setBound(bound);
        r.setDetail(detail);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private Map<String, Object> entryView(DoraRoiEntryEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("providerName", e.getProviderName());
        m.put("serviceName", e.getServiceName());
        m.put("functionType", e.getFunctionType());
        m.put("ictServiceType", e.getIctServiceType());
        m.put("dataLocation", e.getDataLocation());
        m.put("contractEnd", e.getContractEnd() == null ? null : e.getContractEnd().toString());
        m.put("exitPlanPresent", e.isExitPlanPresent());
        m.put("substitutability", e.getSubstitutability());
        m.put("riskRating", e.getRiskRating());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("msspCustomerId", e.getMsspCustomerId() == null ? null : e.getMsspCustomerId().toString());
        m.put("status", e.getStatus());
        m.put("source", e.getSource());
        m.put("notes", e.getNotes());
        return m;
    }

    private Map<String, Object> packView(DoraRoiPackEntity p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId().toString());
        m.put("title", p.getTitle());
        m.put("status", p.getStatus());
        m.put("entryCount", p.getEntryCount());
        m.put("generatedAt", p.getGeneratedAt() == null ? null : p.getGeneratedAt().toString());
        return m;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
