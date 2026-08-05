package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraDossierEntity;
import com.vulnscan.core.entity.CraDossierSectionEntity;
import com.vulnscan.core.entity.CraDossierSyncRunEntity;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.CraDossierRepository;
import com.vulnscan.core.repository.CraDossierSectionRepository;
import com.vulnscan.core.repository.CraDossierSyncRunRepository;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.annotation.Autowired;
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
 * Wave 141 — CRA Annex VII technical documentation dossier lite.
 * Manufacturer technical file cues (risk assessment, SBOM, vulnerability handling,
 * support period, conformity) — not notified-body certification SaaS / not full Annex VII CMS.
 */
@Service
public class CraTechnicalDossierService {

    public static final String CUE =
            "CRA Annex VII technical dossier lite — not notified-body certification SaaS / not full Annex VII CMS";

    private static final List<String[]> SECTION_DEFS = List.of(
            new String[]{"RISK", "Risk assessment"},
            new String[]{"SBOM", "Software bill of materials"},
            new String[]{"VULN_HANDLING", "Vulnerability handling process"},
            new String[]{"SUPPORT", "Support period declaration"},
            new String[]{"CONFORMITY", "Conformity assessment cues"},
            new String[]{"DESIGN", "Design and development documentation"}
    );

    private final CraDossierRepository dossierRepository;
    private final CraDossierSectionRepository sectionRepository;
    private final CraDossierSyncRunRepository syncRunRepository;
    private final CraProductRepository productRepository;
    private final SbomRepository sbomRepository;
    private final CraNis2EvidenceService evidenceService;
    private final CvdDisclosureService cvdDisclosureService;
    private final CraTransparencyService transparencyService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public CraTechnicalDossierService(CraDossierRepository dossierRepository,
                                        CraDossierSectionRepository sectionRepository,
                                        CraDossierSyncRunRepository syncRunRepository,
                                        CraProductRepository productRepository,
                                        SbomRepository sbomRepository,
                                        @Autowired(required = false) CraNis2EvidenceService evidenceService,
                                        @Autowired(required = false) CvdDisclosureService cvdDisclosureService,
                                        @Autowired(required = false) CraTransparencyService transparencyService,
                                        AuditService auditService) {
        this.dossierRepository = dossierRepository;
        this.sectionRepository = sectionRepository;
        this.syncRunRepository = syncRunRepository;
        this.productRepository = productRepository;
        this.sbomRepository = sbomRepository;
        this.evidenceService = evidenceService;
        this.cvdDisclosureService = cvdDisclosureService;
        this.transparencyService = transparencyService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listDossiers(UUID tenantId, UUID productId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraDossierEntity d : dossiersFor(tenantId)) {
            if (productId != null && !productId.equals(d.getProductId())) continue;
            items.add(dossierView(d));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 141);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CraDossierEntity> dossiers = dossiersFor(tenantId);
        int draft = 0, ready = 0, exported = 0;
        int totalSections = 0;
        int totalCompleteness = 0;
        for (CraDossierEntity d : dossiers) {
            switch (nullToEmpty(d.getStatus())) {
                case "READY" -> ready++;
                case "EXPORTED" -> exported++;
                default -> draft++;
            }
            totalSections += d.getSectionCount();
            totalCompleteness += d.getCompletenessPercent();
        }
        double avgCompleteness = dossiers.isEmpty()
                ? 0.0 : Math.round(10.0 * totalCompleteness / dossiers.size()) / 10.0;

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dossiers", dossiers.size());
        out.put("draft", draft);
        out.put("ready", ready);
        out.put("exported", exported);
        out.put("avgCompletenessPercent", avgCompleteness);
        out.put("totalSections", totalSections);
        out.put("products", productsFor(tenantId).size());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 141);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        int productsUpserted = 0;
        if (forceSeed && evidenceService != null) {
            Map<String, Object> syncResult = evidenceService.syncProducts(
                    Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            productsUpserted = syncResult.get("upserted") instanceof Number n ? n.intValue() : 0;
        }

        List<CraProductEntity> products = productsFor(tenantId);
        List<Map<String, Object>> upserted = new ArrayList<>();
        Instant now = Instant.now();

        if (!dryRun) {
            for (CraProductEntity product : products) {
                CraDossierEntity existing = dossierRepository
                        .findByTenantIdAndProductId(tenantId, product.getId()).orElse(null);
                if (existing != null && !forceSeed) continue;

                CraDossierEntity dossier = existing != null ? existing : new CraDossierEntity();
                if (existing == null) {
                    dossier.setId(UUID.randomUUID());
                    dossier.setTenantId(tenantId);
                    dossier.setCreatedAt(now);
                }
                dossier.setRemoteId(product.getRemoteId());
                dossier.setProductId(product.getId());
                dossier.setTitle(product.getName() + " — Annex VII technical dossier");
                dossier.setStatus("DRAFT");
                dossier.setSectionCount(0);
                dossier.setCompletenessPercent(0);
                dossier.setSource(forceSeed ? "SEED" : "SYNC");
                dossier.setUpdatedAt(now);
                dossierRepository.save(dossier);
                upserted.add(dossierView(dossier));
            }
        }

        recordRun(tenantId, forceSeed ? "dossiers-forceSeed" : "dossiers-sync",
                dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("CRA_DOSSIER_SYNC", actor, "CraDossier", null,
                "upserted=" + (dryRun ? 0 : upserted.size()), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("productsUpserted", productsUpserted);
        out.put("dossiersUpserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? List.of() : upserted);
        out.put("wave", 141);
        out.put("cue", dryRun
                ? "CRA dossier sync dry-run — set dryRun:false; forceSeed for lab"
                : "CRA Annex VII dossiers seeded for products (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> generate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        UUID productId = null;
        if (body != null && body.get("productId") != null
                && !String.valueOf(body.get("productId")).isBlank()) {
            productId = UUID.fromString(String.valueOf(body.get("productId")));
        }

        List<CraProductEntity> targets = new ArrayList<>();
        if (productId != null) {
            CraProductEntity p = productRepository.findById(productId)
                    .orElseThrow(() -> new IllegalArgumentException("CRA product not found"));
            targets.add(p);
        } else {
            targets.addAll(productsFor(tenantId));
            if (targets.isEmpty()) {
                throw new IllegalArgumentException("No CRA products — sync first");
            }
        }

        List<Map<String, Object>> generated = new ArrayList<>();
        Instant now = Instant.now();
        for (CraProductEntity product : targets) {
            Map<String, Object> dossierJson = buildDossierJson(product, tenantId, now);
            if (dryRun) {
                Map<String, Object> preview = new LinkedHashMap<>();
                preview.put("productId", product.getId().toString());
                preview.put("sectionCount", dossierJson.get("sectionCount"));
                preview.put("completenessPercent", dossierJson.get("completenessPercent"));
                preview.put("status", "DRY_RUN");
                generated.add(preview);
            } else {
                CraDossierEntity dossier = dossierRepository
                        .findByTenantIdAndProductId(tenantId, product.getId())
                        .orElseGet(() -> {
                            CraDossierEntity d = new CraDossierEntity();
                            d.setId(UUID.randomUUID());
                            d.setTenantId(tenantId);
                            d.setProductId(product.getId());
                            d.setRemoteId(product.getRemoteId());
                            d.setCreatedAt(now);
                            return d;
                        });

                dossier.setTitle(product.getName() + " — Annex VII technical dossier");
                dossier.setStatus("READY");
                dossier.setSectionCount((Integer) dossierJson.get("sectionCount"));
                dossier.setCompletenessPercent((Integer) dossierJson.get("completenessPercent"));
                try {
                    dossier.setSummaryJson(mapper.writeValueAsString(dossierJson.get("summary")));
                    dossier.setExportJson(mapper.writeValueAsString(dossierJson));
                } catch (Exception ignored) {
                }
                dossier.setGeneratedAt(now);
                dossier.setSource("GENERATED");
                dossier.setUpdatedAt(now);
                dossierRepository.save(dossier);

                sectionRepository.deleteByDossierId(dossier.getId());
                @SuppressWarnings("unchecked")
                List<Map<String, Object>> sections = (List<Map<String, Object>>) dossierJson.get("sections");
                for (Map<String, Object> sec : sections) {
                    CraDossierSectionEntity section = new CraDossierSectionEntity();
                    section.setId(UUID.randomUUID());
                    section.setDossierId(dossier.getId());
                    section.setCode(String.valueOf(sec.get("code")));
                    section.setTitle(String.valueOf(sec.get("title")));
                    section.setStatus(String.valueOf(sec.get("status")));
                    section.setEvidenceCue(sec.get("evidenceCue") == null ? null : String.valueOf(sec.get("evidenceCue")));
                    try {
                        section.setDetailJson(mapper.writeValueAsString(sec.get("detail")));
                    } catch (Exception ignored) {
                    }
                    section.setCreatedAt(now);
                    sectionRepository.save(section);
                }
                generated.add(dossierView(dossier));
            }
        }

        recordRun(tenantId, dryRun ? "dossier-generate-dryRun" : "dossier-generate",
                dryRun, 0, dryRun ? 0 : generated.size(), 0, null, actor);
        auditService.record("CRA_DOSSIER_GENERATE", actor, "CraDossier", null,
                "generated=" + generated.size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("generated", dryRun ? 0 : generated.size());
        out.put("items", generated);
        out.put("wave", 141);
        out.put("cue", dryRun
                ? "Would generate CRA Annex VII technical dossier"
                : "Technical dossier generated (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getDossier(UUID dossierId, UUID tenantId) {
        CraDossierEntity dossier = dossierRepository.findById(dossierId)
                .orElseThrow(() -> new IllegalArgumentException("Dossier not found"));
        Map<String, Object> out = dossierView(dossier);
        List<Map<String, Object>> sections = new ArrayList<>();
        for (CraDossierSectionEntity s : sectionRepository.findByDossierIdOrderByCodeAsc(dossierId)) {
            sections.add(sectionView(s));
        }
        out.put("sections", sections);
        out.put("wave", 141);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportDossier(UUID dossierId, UUID tenantId) {
        CraDossierEntity dossier = dossierRepository.findById(dossierId)
                .orElseThrow(() -> new IllegalArgumentException("Dossier not found"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", dossier.getId().toString());
        out.put("productId", dossier.getProductId() == null ? null : dossier.getProductId().toString());
        out.put("remoteId", dossier.getRemoteId());
        out.put("title", dossier.getTitle());
        out.put("status", dossier.getStatus());
        out.put("sectionCount", dossier.getSectionCount());
        out.put("completenessPercent", dossier.getCompletenessPercent());
        out.put("generatedAt", dossier.getGeneratedAt() == null ? null : dossier.getGeneratedAt().toString());
        if (dossier.getExportJson() != null && !dossier.getExportJson().isBlank()) {
            try {
                out.put("export", mapper.readValue(dossier.getExportJson(), Map.class));
            } catch (Exception ex) {
                out.put("exportRaw", dossier.getExportJson());
            }
        }
        List<Map<String, Object>> sections = new ArrayList<>();
        for (CraDossierSectionEntity s : sectionRepository.findByDossierIdOrderByCodeAsc(dossierId)) {
            sections.add(sectionView(s));
        }
        out.put("sections", sections);
        out.put("wave", 141);
        out.put("cue", "Auditor export — " + CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<CraDossierEntity> dossiers = dossiersFor(tenantId);
        List<CraProductEntity> products = productsFor(tenantId);
        int totalSections = 0, presentSections = 0;
        List<Map<String, Object>> gaps = new ArrayList<>();

        for (CraDossierEntity d : dossiers) {
            for (CraDossierSectionEntity s : sectionRepository.findByDossierIdOrderByCodeAsc(d.getId())) {
                totalSections++;
                if ("PRESENT".equals(s.getStatus())) {
                    presentSections++;
                } else {
                    Map<String, Object> gap = new LinkedHashMap<>();
                    gap.put("dossierId", d.getId().toString());
                    gap.put("productId", d.getProductId() == null ? null : d.getProductId().toString());
                    gap.put("code", s.getCode());
                    gap.put("status", s.getStatus());
                    gap.put("title", s.getTitle());
                    gaps.add(gap);
                }
            }
        }

        double score = totalSections == 0
                ? (dossiers.isEmpty() ? 0.0 : dossiers.stream()
                    .mapToInt(CraDossierEntity::getCompletenessPercent).average().orElse(0.0))
                : Math.round(100.0 * presentSections / totalSections * 10.0) / 10.0;

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("dossiers", dossiers.size());
        out.put("products", products.size());
        out.put("productsWithDossier", dossiers.size());
        out.put("sectionsTotal", totalSections);
        out.put("sectionsPresent", presentSections);
        out.put("gaps", gaps.subList(0, Math.min(20, gaps.size())));
        out.put("gapCount", gaps.size());
        out.put("wave", 141);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> sync = sync(
                Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);
        Map<String, Object> generate = generate(
                Map.of("dryRun", dryRun), tenantId, actor);

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, (Integer) sync.get("dossiersUpserted"),
                dryRun ? 0 : (Integer) generate.get("generated"), 1, null, actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("dossiersUpserted", sync.get("dossiersUpserted"));
        out.put("dossiersGenerated", generate.get("generated"));
        out.put("readiness", dryRun ? Map.of("cue", "dry-run — evaluate after commit") : readiness(tenantId));
        out.put("wave", 141);
        out.put("cue", dryRun
                ? "Would sync+generate CRA technical dossiers"
                : "CRA dossier pull-mapped complete (" + CUE + ")");
        return out;
    }

    private Map<String, Object> buildDossierJson(CraProductEntity product, UUID tenantId, Instant now) {
        Map<String, Object> cvdPolicy = cvdDisclosureService == null
                ? defaultCvdPolicy() : cvdDisclosureService.policy();
        Map<String, Object> transparencyCue = transparencyService == null
                ? Map.of("available", false) : Map.of("available", true, "wave", 139);

        List<Map<String, Object>> sections = new ArrayList<>();
        int present = 0;

        for (String[] def : SECTION_DEFS) {
            String code = def[0];
            String title = def[1];
            Map<String, Object> section = buildSection(code, title, product, tenantId, cvdPolicy, transparencyCue, now);
            sections.add(section);
            if ("PRESENT".equals(section.get("status"))) present++;
        }

        int completeness = Math.round(100.0f * present / SECTION_DEFS.size());
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("present", present);
        summary.put("total", SECTION_DEFS.size());
        summary.put("completenessPercent", completeness);

        Map<String, Object> dossier = new LinkedHashMap<>();
        dossier.put("wave", 141);
        dossier.put("framework", "EU CRA Annex VII");
        dossier.put("generatedAt", now.toString());
        dossier.put("cue", CUE);
        dossier.put("product", productView(product));
        dossier.put("sections", sections);
        dossier.put("sectionCount", sections.size());
        dossier.put("completenessPercent", completeness);
        dossier.put("summary", summary);
        dossier.put("cvdPolicy", Map.of(
                "acknowledgeHours", cvdPolicy.get("acknowledgeHours"),
                "criticalFixHours", cvdPolicy.get("criticalFixHours")));
        dossier.put("transparencyCue", transparencyCue);
        return dossier;
    }

    private Map<String, Object> buildSection(String code, String title, CraProductEntity product,
                                              UUID tenantId, Map<String, Object> cvdPolicy,
                                              Map<String, Object> transparencyCue, Instant now) {
        Map<String, Object> detail = new LinkedHashMap<>();
        String status;
        String evidenceCue;

        switch (code) {
            case "RISK" -> {
                detail.put("productType", product.getProductType());
                detail.put("ceMarking", product.isCeMarking());
                detail.put("description", product.getDescription());
                status = product.getDescription() != null && !product.getDescription().isBlank()
                        ? "PRESENT" : "PARTIAL";
                evidenceCue = "Risk assessment from product metadata + CE marking cue";
            }
            case "SBOM" -> {
                boolean hasSbom = product.getApplicationId() != null
                        && !sbomRepository.findByApplicationId(product.getApplicationId()).isEmpty();
                List<String> sbomIds = new ArrayList<>();
                if (product.getApplicationId() != null) {
                    for (SbomEntity sbom : sbomRepository.findByApplicationId(product.getApplicationId())) {
                        sbomIds.add(sbom.getId().toString());
                    }
                }
                detail.put("sbomRequired", product.isSbomRequired());
                detail.put("sbomPresent", hasSbom);
                detail.put("sbomIds", sbomIds);
                status = hasSbom ? "PRESENT" : (product.isSbomRequired() ? "MISSING" : "PARTIAL");
                evidenceCue = hasSbom
                        ? "SBOM linked via application " + product.getApplicationId()
                        : "SBOM required but not yet linked — bind product to application";
            }
            case "VULN_HANDLING" -> {
                detail.put("acknowledgeHours", cvdPolicy.get("acknowledgeHours"));
                detail.put("criticalFixHours", cvdPolicy.get("criticalFixHours"));
                detail.put("triageSla", cvdPolicy.get("triageSla"));
                detail.put("fixSla", cvdPolicy.get("fixSla"));
                detail.put("reporterChannels", cvdPolicy.get("reporterChannels"));
                status = cvdDisclosureService != null ? "PRESENT" : "PARTIAL";
                evidenceCue = "Vulnerability handling from CVD disclosure policy (Wave 133)";
            }
            case "SUPPORT" -> {
                detail.put("supportPeriodEnd", product.getSupportPeriodEnd() == null
                        ? null : product.getSupportPeriodEnd().toString());
                detail.put("manufacturer", product.getManufacturer());
                detail.put("transparencyAvailable", transparencyCue.get("available"));
                Instant end = product.getSupportPeriodEnd();
                status = end != null && end.isAfter(now) ? "PRESENT"
                        : (end != null ? "PARTIAL" : "MISSING");
                evidenceCue = "Support period declaration from product registry + transparency pages";
            }
            case "CONFORMITY" -> {
                detail.put("ceMarking", product.isCeMarking());
                detail.put("productType", product.getProductType());
                detail.put("version", product.getVersion());
                detail.put("manufacturer", product.getManufacturer());
                status = product.isCeMarking() ? "PRESENT" : "PARTIAL";
                evidenceCue = "Conformity assessment cues — CE marking + product type classification";
            }
            case "DESIGN" -> {
                detail.put("version", product.getVersion());
                detail.put("applicationId", product.getApplicationId() == null
                        ? null : product.getApplicationId().toString());
                detail.put("status", product.getStatus());
                status = product.getApplicationId() != null ? "PARTIAL" : "MISSING";
                evidenceCue = "Design documentation linked via bound application portfolio";
            }
            default -> {
                status = "MISSING";
                evidenceCue = "Unknown section";
            }
        }

        Map<String, Object> section = new LinkedHashMap<>();
        section.put("code", code);
        section.put("title", title);
        section.put("status", status);
        section.put("evidenceCue", evidenceCue);
        section.put("detail", detail);
        return section;
    }

    private Map<String, Object> defaultCvdPolicy() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("acknowledgeHours", 24);
        out.put("criticalFixHours", 72);
        out.put("triageSla", "24h acknowledge");
        out.put("fixSla", "72h critical fix");
        out.put("reporterChannels", List.of("security@vulnscan.local"));
        return out;
    }

    private Map<String, Object> dossierView(CraDossierEntity d) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", d.getId().toString());
        out.put("tenantId", d.getTenantId() == null ? null : d.getTenantId().toString());
        out.put("remoteId", d.getRemoteId());
        out.put("productId", d.getProductId() == null ? null : d.getProductId().toString());
        out.put("title", d.getTitle());
        out.put("status", d.getStatus());
        out.put("sectionCount", d.getSectionCount());
        out.put("completenessPercent", d.getCompletenessPercent());
        out.put("source", d.getSource());
        out.put("generatedAt", d.getGeneratedAt() == null ? null : d.getGeneratedAt().toString());
        out.put("createdAt", d.getCreatedAt().toString());
        out.put("updatedAt", d.getUpdatedAt() == null ? null : d.getUpdatedAt().toString());
        return out;
    }

    private Map<String, Object> sectionView(CraDossierSectionEntity s) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", s.getId().toString());
        out.put("code", s.getCode());
        out.put("title", s.getTitle());
        out.put("status", s.getStatus());
        out.put("evidenceCue", s.getEvidenceCue());
        if (s.getDetailJson() != null && !s.getDetailJson().isBlank()) {
            try {
                out.put("detail", mapper.readValue(s.getDetailJson(), Map.class));
            } catch (Exception ex) {
                out.put("detailRaw", s.getDetailJson());
            }
        }
        return out;
    }

    private Map<String, Object> productView(CraProductEntity p) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", p.getId().toString());
        out.put("remoteId", p.getRemoteId());
        out.put("name", p.getName());
        out.put("productType", p.getProductType());
        out.put("version", p.getVersion());
        out.put("manufacturer", p.getManufacturer());
        out.put("ceMarking", p.isCeMarking());
        out.put("sbomRequired", p.isSbomRequired());
        out.put("status", p.getStatus());
        out.put("applicationId", p.getApplicationId() == null ? null : p.getApplicationId().toString());
        out.put("supportPeriodEnd", p.getSupportPeriodEnd() == null ? null : p.getSupportPeriodEnd().toString());
        return out;
    }

    private List<CraProductEntity> productsFor(UUID tenantId) {
        return tenantId == null
                ? productRepository.findAllByOrderByNameAsc()
                : productRepository.findByTenantIdOrderByNameAsc(tenantId);
    }

    private List<CraDossierEntity> dossiersFor(UUID tenantId) {
        return tenantId == null
                ? dossierRepository.findAllByOrderByCreatedAtDesc()
                : dossierRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CraDossierSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraDossierSyncRunEntity r : runs) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("mode", r.getMode());
            row.put("dryRun", r.isDryRun());
            row.put("upserted", r.getUpserted());
            row.put("generated", r.getGenerated());
            row.put("createdAt", r.getCreatedAt().toString());
            items.add(row);
            if (items.size() >= limit) break;
        }
        return items;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun,
                           int upserted, int generated, int pulled, String detail, String actor) {
        CraDossierSyncRunEntity run = new CraDossierSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setUpserted(upserted);
        run.setGenerated(generated);
        run.setPulled(pulled);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
