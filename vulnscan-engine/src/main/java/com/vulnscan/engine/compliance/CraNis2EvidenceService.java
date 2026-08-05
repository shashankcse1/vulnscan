package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.CraEvidencePackEntity;
import com.vulnscan.core.entity.CraObligationEntity;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CraSyncRunEntity;
import com.vulnscan.core.entity.GateEvaluationEntity;
import com.vulnscan.core.entity.OpenVexDocumentEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.CraEvidencePackRepository;
import com.vulnscan.core.repository.CraObligationRepository;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CraSyncRunEntityRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.GateEvaluationRepository;
import com.vulnscan.core.repository.OpenVexDocumentRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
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

/**
 * Wave 127 — EU CRA / NIS2 product-security evidence pack lite.
 * Self-hosted evidence OS over SBOM/OpenVEX/gates/portfolio — not ENISA submission SaaS,
 * not full CRA notified-body product, not NIS2 operator GRC suite.
 */
@Service
public class CraNis2EvidenceService {

    public static final String CUE =
            "CRA/NIS2 evidence pack lite — not ENISA submission SaaS / full notified-body CRA / NIS2 operator GRC";

    private final CraProductRepository productRepository;
    private final CraObligationRepository obligationRepository;
    private final CraEvidencePackRepository evidencePackRepository;
    private final CraSyncRunEntityRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final SbomRepository sbomRepository;
    private final FindingRepository findingRepository;
    private final OpenVexDocumentRepository openVexDocumentRepository;
    private final GateEvaluationRepository gateEvaluationRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public CraNis2EvidenceService(CraProductRepository productRepository,
                                  CraObligationRepository obligationRepository,
                                  CraEvidencePackRepository evidencePackRepository,
                                  CraSyncRunEntityRepository syncRunRepository,
                                  ApplicationRepository applicationRepository,
                                  SbomRepository sbomRepository,
                                  FindingRepository findingRepository,
                                  OpenVexDocumentRepository openVexDocumentRepository,
                                  GateEvaluationRepository gateEvaluationRepository,
                                  AuditService auditService) {
        this.productRepository = productRepository;
        this.obligationRepository = obligationRepository;
        this.evidencePackRepository = evidencePackRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.sbomRepository = sbomRepository;
        this.findingRepository = findingRepository;
        this.openVexDocumentRepository = openVexDocumentRepository;
        this.gateEvaluationRepository = gateEvaluationRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listProducts(UUID tenantId, String q, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraProductEntity e : productsFor(tenantId)) {
            if (st != null && !st.equals(e.getStatus())) continue;
            if (needle != null) {
                String hay = (e.getName() + " " + e.getRemoteId() + " "
                        + nullToEmpty(e.getProductType()) + " " + nullToEmpty(e.getManufacturer()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(productView(e));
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
        List<CraProductEntity> products = productsFor(tenantId);
        List<CraObligationEntity> obligations = obligationsFor(tenantId);
        int open = 0, met = 0, overdue = 0, bound = 0;
        for (CraObligationEntity o : obligations) {
            switch (nullToEmpty(o.getStatus())) {
                case "MET" -> met++;
                case "OVERDUE" -> overdue++;
                default -> open++;
            }
        }
        for (CraProductEntity p : products) {
            if (p.getApplicationId() != null) bound++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("products", products.size());
        out.put("bound", bound);
        out.put("obligations", obligations.size());
        out.put("obligationsOpen", open);
        out.put("obligationsMet", met);
        out.put("obligationsOverdue", overdue);
        out.put("evidencePacks", evidencePacksFor(tenantId).size());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncProducts(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        List<Map<String, Object>> candidates = seedProducts(limit);
        String mode = forceSeed ? "products-forceSeed" : "products-seed";

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(productView(upsertProduct(tenantId, c, "SEED")));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("CRA_PRODUCT_SYNC", actor, "CraProduct", null,
                "upserted=" + (dryRun ? 0 : upserted.size()), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "CRA/NIS2 product sync dry-run — set dryRun:false; forceSeed for lab"
                : "CRA/NIS2 products seeded (lab catalog; " + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID productId, Map<String, Object> body, UUID tenantId, String actor) {
        CraProductEntity e = productRepository.findById(productId)
                .orElseThrow(() -> new IllegalArgumentException("CRA product not found"));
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
            applicationId = findOrCreateApp("cra-" + e.getRemoteId(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setStatus("ACTIVE");
        e.setUpdatedAt(Instant.now());
        productRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("CRA_PRODUCT_BOUND", actor, "CraProduct", e.getId().toString(),
                applicationId.toString(), tenantId);

        Map<String, Object> out = productView(e);
        out.put("bound", true);
        out.put("cue", "CRA product bound to local application");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listObligations(UUID tenantId, UUID productId, String framework, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String fw = framework == null || framework.isBlank() ? null : framework.trim().toUpperCase(Locale.ROOT);
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraObligationEntity o : obligationsFor(tenantId)) {
            if (productId != null && !productId.equals(o.getProductId())) continue;
            if (fw != null && !fw.equals(o.getFramework())) continue;
            if (st != null && !st.equals(o.getStatus())) continue;
            items.add(obligationView(o));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncObligations(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        if (productsFor(tenantId).isEmpty() || forceSeed) {
            syncProducts(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        int checked = 0;
        if (!dryRun) {
            for (CraProductEntity product : productsFor(tenantId)) {
                for (Map<String, Object> template : obligationTemplates()) {
                    checked++;
                    upserted.add(obligationView(upsertObligation(tenantId, product.getId(), template, "SEED")));
                }
            }
        } else {
            checked = productsFor(tenantId).size() * obligationTemplates().size();
        }

        recordRun(tenantId, "obligations-sync", dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("CRA_OBLIGATION_SYNC", actor, "CraObligation", null,
                "upserted=" + (dryRun ? 0 : upserted.size()), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "obligations-forceSeed");
        out.put("checked", checked);
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? List.of() : upserted.subList(0, Math.min(20, upserted.size())));
        out.put("cue", dryRun
                ? "CRA/NIS2 obligation sync dry-run"
                : "CRA Art.10/13/20 + NIS2 Art.23 + DORA ICT risk obligations seeded (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> evaluateObligations(Map<String, Object> body, UUID tenantId, String actor) {
        UUID productFilter = null;
        if (body != null && body.get("productId") != null
                && !String.valueOf(body.get("productId")).isBlank()) {
            productFilter = UUID.fromString(String.valueOf(body.get("productId")));
        }

        Instant now = Instant.now();
        int evaluated = 0, met = 0, overdue = 0, open = 0;
        List<Map<String, Object>> changes = new ArrayList<>();

        for (CraObligationEntity o : obligationsFor(tenantId)) {
            if (productFilter != null && !productFilter.equals(o.getProductId())) continue;
            CraProductEntity product = productRepository.findById(o.getProductId()).orElse(null);
            if (product == null) continue;

            String prev = o.getStatus();
            String next = evaluateOne(o, product, tenantId, now);
            if (!next.equals(prev)) {
                o.setStatus(next);
                if ("MET".equals(next)) {
                    o.setMetAt(now);
                } else {
                    o.setMetAt(null);
                }
                o.setUpdatedAt(now);
                obligationRepository.save(o);
                Map<String, Object> ch = new LinkedHashMap<>();
                ch.put("code", o.getCode());
                ch.put("from", prev);
                ch.put("to", next);
                changes.add(ch);
            }
            evaluated++;
            switch (next) {
                case "MET" -> met++;
                case "OVERDUE" -> overdue++;
                default -> open++;
            }
        }

        recordRun(tenantId, "obligations-evaluate", false, evaluated, 0, 0, null, actor);
        auditService.record("CRA_OBLIGATION_EVALUATE", actor, "CraObligation", null,
                "evaluated=" + evaluated, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evaluated", evaluated);
        out.put("met", met);
        out.put("overdue", overdue);
        out.put("open", open);
        out.put("changes", changes);
        out.put("cue", "Heuristic obligation evaluation from SBOM/findings/support period (" + CUE + ")");
        return out;
    }

    /**
     * Wave 322/323 — apply Trivy/Grype failed advisories as CRA Art.20 SBOM obligation evidence cues.
     */
    @Transactional
    public List<Map<String, Object>> applyArt20EvidenceFromSca(List<Map<String, Object>> mappings,
                                                               String sourceLabel,
                                                               int wave,
                                                               UUID tenantId,
                                                               String actor) {
        if (obligationsFor(tenantId).stream().noneMatch(o -> "CRA-Art20-sbom".equals(o.getCode()))) {
            syncObligations(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
        Instant now = Instant.now();
        List<Map<String, Object>> updated = new ArrayList<>();
        String sampleId = mappings.isEmpty() ? "none"
                : String.valueOf(mappings.get(0).getOrDefault("advisoryId", "sca"));
        String evidence = sourceLabel + " advisory " + sampleId
                + " failed — mapped to CRA-Art20-sbom (Wave " + wave + " catalog-eval); count="
                + mappings.size();
        for (CraObligationEntity o : obligationsFor(tenantId)) {
            if (!"CRA-Art20-sbom".equals(o.getCode())) continue;
            o.setStatus("MET");
            o.setMetAt(now);
            o.setUpdatedAt(now);
            o.setEvidenceJson(toJson(Map.of(
                    "source", sourceLabel,
                    "wave", wave,
                    "failedAdvisoryCount", mappings.size(),
                    "cue", evidence,
                    "euArticleTags", List.of("CRA-Art20"))));
            obligationRepository.save(o);
            Map<String, Object> view = obligationView(o);
            view.put("evidenceCue", evidence);
            view.put("euArticleTags", List.of("CRA-Art20"));
            updated.add(view);
        }
        if (!updated.isEmpty()) {
            auditService.record("CRA_ART20_EVIDENCE_FROM_SCA", actor, "CraObligation", sourceLabel,
                    "updated=" + updated.size(), tenantId);
        }
        return updated;
    }

    @Transactional
    public Map<String, Object> generateEvidencePack(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String packType = body == null || body.get("packType") == null
                ? "AUDITOR" : String.valueOf(body.get("packType")).toUpperCase(Locale.ROOT);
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
            Map<String, Object> packJson = buildPackJson(product, tenantId, packType, now);
            if (dryRun) {
                Map<String, Object> preview = new LinkedHashMap<>();
                preview.put("productId", product.getId().toString());
                preview.put("packType", packType);
                preview.put("artifactCount", packJson.get("artifactCount"));
                preview.put("status", "DRY_RUN");
                generated.add(preview);
            } else {
                CraEvidencePackEntity pack = new CraEvidencePackEntity();
                pack.setId(UUID.randomUUID());
                pack.setTenantId(tenantId);
                pack.setProductId(product.getId());
                pack.setPackType(packType);
                pack.setTitle(product.getName() + " " + packType + " evidence pack");
                pack.setStatus("READY");
                pack.setArtifactCount((Integer) packJson.get("artifactCount"));
                try {
                    pack.setSummaryJson(mapper.writeValueAsString(packJson.get("summary")));
                    pack.setExportJson(mapper.writeValueAsString(packJson));
                } catch (Exception ignored) {
                }
                pack.setGeneratedAt(now);
                pack.setExpiresAt(now.plus(Duration.ofDays(90)));
                pack.setSource("GENERATED");
                pack.setCreatedAt(now);
                pack.setUpdatedAt(now);
                evidencePackRepository.save(pack);
                generated.add(evidencePackView(pack));
            }
        }

        recordRun(tenantId, dryRun ? "evidence-generate-dryRun" : "evidence-generate",
                dryRun, dryRun ? 0 : generated.size(), 0, 0, packType, actor);
        auditService.record("CRA_EVIDENCE_GENERATE", actor, "CraEvidencePack", null,
                "packs=" + generated.size() + " type=" + packType, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("packType", packType);
        out.put("generated", dryRun ? 0 : generated.size());
        out.put("items", generated);
        out.put("cue", dryRun
                ? "Would generate CRA/NIS2 evidence pack"
                : "Evidence pack generated (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listEvidencePacks(UUID tenantId, UUID productId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraEvidencePackEntity p : evidencePacksFor(tenantId)) {
            if (productId != null && !productId.equals(p.getProductId())) continue;
            items.add(evidencePackView(p));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportEvidencePack(UUID packId, UUID tenantId) {
        CraEvidencePackEntity pack = evidencePackRepository.findById(packId)
                .orElseThrow(() -> new IllegalArgumentException("Evidence pack not found"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", pack.getId().toString());
        out.put("productId", pack.getProductId() == null ? null : pack.getProductId().toString());
        out.put("packType", pack.getPackType());
        out.put("title", pack.getTitle());
        out.put("status", pack.getStatus());
        out.put("artifactCount", pack.getArtifactCount());
        out.put("generatedAt", pack.getGeneratedAt() == null ? null : pack.getGeneratedAt().toString());
        out.put("expiresAt", pack.getExpiresAt() == null ? null : pack.getExpiresAt().toString());
        if (pack.getExportJson() != null && !pack.getExportJson().isBlank()) {
            try {
                out.put("export", mapper.readValue(pack.getExportJson(), Map.class));
            } catch (Exception ex) {
                out.put("exportRaw", pack.getExportJson());
            }
        }
        out.put("cue", "Auditor export — " + CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<CraObligationEntity> obligations = obligationsFor(tenantId);
        List<CraProductEntity> products = productsFor(tenantId);
        int total = obligations.size();
        int met = 0;
        List<Map<String, Object>> gaps = new ArrayList<>();

        for (CraObligationEntity o : obligations) {
            if ("MET".equals(o.getStatus()) || "WAIVED".equals(o.getStatus())) {
                met++;
            } else {
                Map<String, Object> gap = new LinkedHashMap<>();
                gap.put("code", o.getCode());
                gap.put("framework", o.getFramework());
                gap.put("status", o.getStatus());
                gap.put("title", o.getTitle());
                gaps.add(gap);
            }
        }

        double score = total == 0 ? 0.0 : Math.round(100.0 * met / total * 10.0) / 10.0;
        int bound = 0;
        for (CraProductEntity p : products) {
            if (p.getApplicationId() != null) bound++;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("obligationsTotal", total);
        out.put("obligationsMet", met);
        out.put("products", products.size());
        out.put("productsBound", bound);
        out.put("evidencePacks", evidencePacksFor(tenantId).size());
        out.put("gaps", gaps.subList(0, Math.min(20, gaps.size())));
        out.put("gapCount", gaps.size());
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        String packType = body == null || body.get("packType") == null
                ? "RELEASE" : String.valueOf(body.get("packType")).toUpperCase(Locale.ROOT);

        Map<String, Object> syncProducts = syncProducts(
                Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);
        Map<String, Object> syncObligations = syncObligations(
                Map.of("forceSeed", true, "dryRun", false), tenantId, actor);

        int bound = 0;
        if (!dryRun) {
            for (CraProductEntity p : productsFor(tenantId)) {
                if (p.getApplicationId() == null) {
                    bind(p.getId(), Map.of("autoCreate", true), tenantId, actor);
                    bound++;
                }
            }
            evaluateObligations(Map.of(), tenantId, actor);
        }

        Map<String, Object> generate = generateEvidencePack(
                Map.of("dryRun", dryRun, "packType", packType), tenantId, actor);

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, (Integer) syncObligations.get("upserted"), dryRun ? 0 : (Integer) generate.get("generated"),
                bound, null, actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("productsUpserted", syncProducts.get("upserted"));
        out.put("obligationsUpserted", syncObligations.get("upserted"));
        out.put("bound", bound);
        out.put("packsGenerated", generate.get("generated"));
        out.put("readiness", dryRun ? Map.of("cue", "dry-run — evaluate after commit") : readiness(tenantId));
        out.put("cue", dryRun
                ? "Would seed+evaluate+generate for bound CRA products"
                : "CRA/NIS2 pull-mapped complete (" + CUE + ")");
        return out;
    }

    private String evaluateOne(CraObligationEntity o, CraProductEntity product, UUID tenantId, Instant now) {
        String code = o.getCode();
        UUID appId = product.getApplicationId();
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("evaluatedAt", now.toString());
        evidence.put("productRemoteId", product.getRemoteId());

        if (code.startsWith("CRA-Art20") || code.contains("sbom")) {
            boolean hasSbom = appId != null && !sbomRepository.findByApplicationId(appId).isEmpty();
            evidence.put("sbomPresent", hasSbom);
            evidence.put("sbomRequired", product.isSbomRequired());
            o.setEvidenceJson(toJson(evidence));
            if (!product.isSbomRequired() || hasSbom) return "MET";
            return "OPEN";
        }

        if (code.startsWith("CRA-Art13") || code.contains("support")) {
            Instant end = product.getSupportPeriodEnd();
            evidence.put("supportPeriodEnd", end == null ? null : end.toString());
            o.setEvidenceJson(toJson(evidence));
            if (end != null && end.isAfter(now)) return "MET";
            if (end != null && end.isBefore(now)) return "OVERDUE";
            return "OPEN";
        }

        if (code.startsWith("CRA-Art10")) {
            long critical = tenantId == null
                    ? findingRepository.countBySeverity(Severity.CRITICAL)
                    : findingRepository.countByTenantIdAndSeverity(tenantId, Severity.CRITICAL);
            evidence.put("criticalFindings", critical);
            evidence.put("slaHours", o.getSlaHours());
            o.setEvidenceJson(toJson(evidence));
            if (critical == 0) return "MET";
            Integer sla = o.getSlaHours();
            if (sla != null && o.getDueAt() != null && o.getDueAt().isBefore(now)) return "OVERDUE";
            return "OPEN";
        }

        if (code.startsWith("NIS2")) {
            evidence.put("incidentCue", "NIS2 Art.23 incident reporting — manual attestation required");
            o.setEvidenceJson(toJson(evidence));
            return "OPEN";
        }

        if (code.startsWith("DORA")) {
            evidence.put("ictRiskCue", "DORA ICT risk management — portfolio/gate linkage heuristic");
            o.setEvidenceJson(toJson(evidence));
            if (appId != null) {
                List<GateEvaluationEntity> gates = gateEvaluationRepository.findByApplicationIdOrderByCreatedAtDesc(appId);
                if (!gates.isEmpty() && gates.get(0).isPassed()) return "MET";
            }
            return "OPEN";
        }

        o.setEvidenceJson(toJson(evidence));
        return o.getStatus() == null ? "OPEN" : o.getStatus();
    }

    private Map<String, Object> buildPackJson(CraProductEntity product, UUID tenantId,
                                               String packType, Instant now) {
        Map<String, Object> pack = new LinkedHashMap<>();
        pack.put("wave", 127);
        pack.put("packType", packType);
        pack.put("generatedAt", now.toString());
        pack.put("cue", CUE);
        pack.put("product", productView(product));

        List<Map<String, Object>> obligationRollup = new ArrayList<>();
        int met = 0, open = 0, overdue = 0;
        for (CraObligationEntity o : obligationRepository.findByProductIdOrderByCodeAsc(product.getId())) {
            obligationRollup.add(obligationView(o));
            switch (nullToEmpty(o.getStatus())) {
                case "MET", "WAIVED" -> met++;
                case "OVERDUE" -> overdue++;
                default -> open++;
            }
        }
        pack.put("obligations", obligationRollup);
        pack.put("obligationSummary", Map.of("met", met, "open", open, "overdue", overdue));

        List<String> sbomIds = new ArrayList<>();
        if (product.getApplicationId() != null) {
            for (SbomEntity sbom : sbomRepository.findByApplicationId(product.getApplicationId())) {
                sbomIds.add(sbom.getId().toString());
            }
        }
        pack.put("linkedSbomIds", sbomIds);

        List<Map<String, Object>> vexCues = new ArrayList<>();
        for (OpenVexDocumentEntity doc : openVexFor(tenantId)) {
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("remoteId", doc.getRemoteId());
            v.put("name", doc.getName());
            vexCues.add(v);
            if (vexCues.size() >= 5) break;
        }
        pack.put("openVexCue", vexCues.isEmpty()
                ? "No OpenVEX documents synced — Wave 106 catalog optional"
                : vexCues);

        List<Map<String, Object>> gateCues = new ArrayList<>();
        if (product.getApplicationId() != null) {
            for (GateEvaluationEntity g : gateEvaluationRepository
                    .findByApplicationIdOrderByCreatedAtDesc(product.getApplicationId())) {
                Map<String, Object> gc = new LinkedHashMap<>();
                gc.put("policy", g.getPolicy());
                gc.put("passed", g.isPassed());
                gc.put("createdAt", g.getCreatedAt() == null ? null : g.getCreatedAt().toString());
                gateCues.add(gc);
                if (gateCues.size() >= 3) break;
            }
        }
        pack.put("gateCue", gateCues.isEmpty()
                ? "No gate evaluations — quality gate Wave 58/91 optional"
                : gateCues);

        int artifacts = 1 + obligationRollup.size() + sbomIds.size() + vexCues.size() + gateCues.size();
        pack.put("artifactCount", artifacts);
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("productName", product.getName());
        summary.put("packType", packType);
        summary.put("obligationsMet", met);
        summary.put("sbomCount", sbomIds.size());
        pack.put("summary", summary);
        return pack;
    }

    private CraProductEntity upsertProduct(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        CraProductEntity e = (tenantId == null
                ? productRepository.findByRemoteId(remoteId)
                : productRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(CraProductEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.get("name")));
        e.setProductType(String.valueOf(c.get("productType")));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setManufacturer(c.get("manufacturer") == null ? null : String.valueOf(c.get("manufacturer")));
        e.setCeMarking(c.get("ceMarking") != null && Boolean.parseBoolean(String.valueOf(c.get("ceMarking"))));
        e.setSbomRequired(c.get("sbomRequired") == null
                || Boolean.parseBoolean(String.valueOf(c.get("sbomRequired"))));
        e.setStatus(c.get("status") == null ? "DRAFT" : String.valueOf(c.get("status")));
        if (c.get("supportPeriodEnd") instanceof Instant inst) {
            e.setSupportPeriodEnd(inst);
        } else if (c.get("supportPeriodEndDays") instanceof Number n) {
            e.setSupportPeriodEnd(Instant.now().plus(Duration.ofDays(n.longValue())));
        }
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setUpdatedAt(Instant.now());
        return productRepository.save(e);
    }

    private CraObligationEntity upsertObligation(UUID tenantId, UUID productId,
                                                  Map<String, Object> t, String source) {
        String code = String.valueOf(t.get("code"));
        CraObligationEntity e = (tenantId == null
                ? obligationRepository.findByTenantIdAndProductIdAndCode(null, productId, code)
                : obligationRepository.findByTenantIdAndProductIdAndCode(tenantId, productId, code))
                .orElseGet(CraObligationEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setCode(code);
            e.setProductId(productId);
        }
        e.setTenantId(tenantId);
        e.setFramework(String.valueOf(t.get("framework")));
        e.setTitle(String.valueOf(t.get("title")));
        if (t.get("slaHours") instanceof Number n) e.setSlaHours(n.intValue());
        e.setSeverity(t.get("severity") == null ? null : String.valueOf(t.get("severity")));
        if (e.getStatus() == null || "OPEN".equals(e.getStatus())) {
            e.setStatus("OPEN");
        }
        if (t.get("slaHours") instanceof Number sla) {
            e.setDueAt(Instant.now().plus(Duration.ofHours(sla.longValue())));
        }
        e.setSource(source);
        e.setUpdatedAt(Instant.now());
        return obligationRepository.save(e);
    }

    private List<Map<String, Object>> seedProducts(int limit) {
        Object[][] rows = {
                {"vulnscan-server", "VulnScan Server", "SOFTWARE", "1.0.0", "VulnScan GmbH",
                        true, true, "ACTIVE", 730,
                        "Primary self-hosted vulnerability management platform (CRA software product)"},
                {"edge-gateway-fw", "Edge Gateway Firmware", "EMBEDDED", "2.4.1", "EdgeIoT AG",
                        true, true, "ACTIVE", 365,
                        "Network edge gateway firmware with secure boot (CRA embedded product)"},
                {"mobile-sdk", "Mobile Security SDK", "SOFTWARE", "0.9.2", "VulnScan GmbH",
                        false, true, "DRAFT", 180,
                        "Mobile app security SDK for OEM integrators (NIS2-relevant supply chain)"},
                {"iot-sensor-hub", "IoT Sensor Hub", "DEVICE", "3.1.0", "SensorCo EU",
                        true, true, "ACTIVE", 540,
                        "Industrial IoT sensor hub with CE marking (CRA device product)"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("productType", r[2]);
            m.put("version", r[3]);
            m.put("manufacturer", r[4]);
            m.put("ceMarking", r[5]);
            m.put("sbomRequired", r[6]);
            m.put("status", r[7]);
            m.put("supportPeriodEndDays", r[8]);
            m.put("description", r[9]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> obligationTemplates() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(template("CRA-Art10-24h", "CRA", "CRA Art.10 — actively exploited vulnerability notification (24h)",
                24, "CRITICAL"));
        out.add(template("CRA-Art10-72h", "CRA", "CRA Art.10 — vulnerability notification to ENISA (72h cue)",
                72, "HIGH"));
        out.add(template("CRA-Art13-support", "CRA", "CRA Art.13 — security support period maintenance",
                null, "MEDIUM"));
        out.add(template("CRA-Art20-sbom", "CRA", "CRA Art.20 — SBOM provision for product",
                null, "HIGH"));
        out.add(template("NIS2-Art23-incident", "NIS2", "NIS2 Art.23 — significant incident reporting cue",
                24, "CRITICAL"));
        out.add(template("DORA-ICT-risk", "DORA", "DORA — ICT risk management framework linkage cue",
                null, "MEDIUM"));
        return out;
    }

    private Map<String, Object> template(String code, String framework, String title,
                                          Integer slaHours, String severity) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", code);
        m.put("framework", framework);
        m.put("title", title);
        m.put("slaHours", slaHours);
        m.put("severity", severity);
        return m;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "cra-product" : name.trim();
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
        app.setOwners("cra-evidence");
        return applicationRepository.save(app);
    }

    private List<CraProductEntity> productsFor(UUID tenantId) {
        if (tenantId == null) return productRepository.findAllByOrderByNameAsc();
        List<CraProductEntity> t = productRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return productRepository.findAllByOrderByNameAsc();
    }

    private List<CraObligationEntity> obligationsFor(UUID tenantId) {
        if (tenantId == null) return obligationRepository.findAllByOrderByCodeAsc();
        List<CraObligationEntity> t = obligationRepository.findByTenantIdOrderByCodeAsc(tenantId);
        if (!t.isEmpty()) return t;
        return obligationRepository.findAllByOrderByCodeAsc();
    }

    private List<CraEvidencePackEntity> evidencePacksFor(UUID tenantId) {
        if (tenantId == null) return evidencePackRepository.findAllByOrderByGeneratedAtDescCreatedAtDesc();
        List<CraEvidencePackEntity> t = evidencePackRepository.findByTenantIdOrderByGeneratedAtDescCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return evidencePackRepository.findAllByOrderByGeneratedAtDescCreatedAtDesc();
    }

    private List<OpenVexDocumentEntity> openVexFor(UUID tenantId) {
        if (tenantId == null) return openVexDocumentRepository.findAllByOrderByNameAsc();
        List<OpenVexDocumentEntity> t = openVexDocumentRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return openVexDocumentRepository.findAllByOrderByNameAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CraSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CraSyncRunEntity r : runs) {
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
                           int upserted, int pulled, int bound, String detail, String actor) {
        CraSyncRunEntity r = new CraSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setPulled(pulled);
        r.setBound(bound);
        r.setDetail(detail);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private Map<String, Object> productView(CraProductEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("productType", e.getProductType());
        m.put("version", e.getVersion());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("supportPeriodEnd", e.getSupportPeriodEnd() == null ? null : e.getSupportPeriodEnd().toString());
        m.put("manufacturer", e.getManufacturer());
        m.put("ceMarking", e.isCeMarking());
        m.put("sbomRequired", e.isSbomRequired());
        m.put("status", e.getStatus());
        m.put("source", e.getSource());
        m.put("description", e.getDescription());
        return m;
    }

    private Map<String, Object> obligationView(CraObligationEntity o) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", o.getId().toString());
        m.put("productId", o.getProductId() == null ? null : o.getProductId().toString());
        m.put("code", o.getCode());
        m.put("framework", o.getFramework());
        m.put("title", o.getTitle());
        m.put("slaHours", o.getSlaHours());
        m.put("severity", o.getSeverity());
        m.put("status", o.getStatus());
        m.put("dueAt", o.getDueAt() == null ? null : o.getDueAt().toString());
        m.put("metAt", o.getMetAt() == null ? null : o.getMetAt().toString());
        m.put("source", o.getSource());
        return m;
    }

    private Map<String, Object> evidencePackView(CraEvidencePackEntity p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId().toString());
        m.put("productId", p.getProductId() == null ? null : p.getProductId().toString());
        m.put("packType", p.getPackType());
        m.put("title", p.getTitle());
        m.put("status", p.getStatus());
        m.put("artifactCount", p.getArtifactCount());
        m.put("generatedAt", p.getGeneratedAt() == null ? null : p.getGeneratedAt().toString());
        m.put("expiresAt", p.getExpiresAt() == null ? null : p.getExpiresAt().toString());
        return m;
    }

    private String toJson(Map<String, Object> m) {
        try {
            return mapper.writeValueAsString(m);
        } catch (Exception ex) {
            return "{}";
        }
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
