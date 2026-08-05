package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraDocEntity;
import com.vulnscan.core.entity.CraDocSyncRunEntity;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.repository.CraDocRepository;
import com.vulnscan.core.repository.CraDocSyncRunRepository;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 146 — CRA EU Declaration of Conformity (DoC) lite.
 * Manufacturer DoC document cues (identity, product, essential requirements, standards, signatory) —
 * not notified-body certification SaaS / not eIDAS qualified signature / not full legal DoC CMS.
 */
@Service
public class CraDeclarationOfConformityService {

    public static final String CUE =
            "CRA EU Declaration of Conformity lite — not notified-body certification SaaS / not eIDAS qualified signature / not full legal DoC CMS";

    private static final List<Map<String, String>> DEFAULT_STANDARDS = List.of(
            Map.of("code", "EN 303 645", "title", "Cyber Security for Consumer IoT Baseline Requirements"),
            Map.of("code", "ETSI EN 303 645 V2.1.1", "title", "Consumer IoT cybersecurity baseline"),
            Map.of("code", "EU CRA (Regulation (EU) 2024/2847)", "title", "Cyber Resilience Act essential requirements Art. 13")
    );

    private static final List<Map<String, String>> ESSENTIAL_REQUIREMENTS = List.of(
            Map.of("article", "CRA Art. 13(1)", "requirement", "Products with digital elements designed securely by default"),
            Map.of("article", "CRA Art. 13(2)", "requirement", "Vulnerability handling and security updates for support period"),
            Map.of("article", "CRA Art. 13(3)", "requirement", "Security by design and default configuration"),
            Map.of("article", "CRA Art. 13(4)", "requirement", "Protection of confidentiality, integrity and availability"),
            Map.of("article", "CRA Art. 14", "requirement", "Coordinated vulnerability disclosure process")
    );

    private final CraDocRepository docRepository;
    private final CraDocSyncRunRepository syncRunRepository;
    private final CraProductRepository productRepository;
    private final CraNis2EvidenceService evidenceService;
    private final CraTransparencyService transparencyService;
    private final ObjectProvider<CraTechnicalDossierService> dossierServiceProvider;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public CraDeclarationOfConformityService(CraDocRepository docRepository,
                                                CraDocSyncRunRepository syncRunRepository,
                                                CraProductRepository productRepository,
                                                @Autowired(required = false) CraNis2EvidenceService evidenceService,
                                                @Autowired(required = false) CraTransparencyService transparencyService,
                                                ObjectProvider<CraTechnicalDossierService> dossierServiceProvider,
                                                AuditService auditService) {
        this.docRepository = docRepository;
        this.syncRunRepository = syncRunRepository;
        this.productRepository = productRepository;
        this.evidenceService = evidenceService;
        this.transparencyService = transparencyService;
        this.dossierServiceProvider = dossierServiceProvider;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listDocs(UUID tenantId, String productRemoteId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraDocEntity d : docsFor(tenantId)) {
            if (productRemoteId != null && !productRemoteId.isBlank()
                    && !productRemoteId.equals(d.getProductRemoteId())) {
                continue;
            }
            items.add(docView(d));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 146);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CraDocEntity> docs = docsFor(tenantId);
        int draft = 0, ready = 0, signed = 0, revoked = 0;
        for (CraDocEntity d : docs) {
            switch (nullToEmpty(d.getStatus())) {
                case "READY" -> ready++;
                case "SIGNED" -> signed++;
                case "REVOKED" -> revoked++;
                default -> draft++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("docs", docs.size());
        out.put("draft", draft);
        out.put("ready", ready);
        out.put("signed", signed);
        out.put("revoked", revoked);
        out.put("activeProducts", activeProducts(tenantId).size());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 146);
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

        List<CraProductEntity> products = activeProducts(tenantId);
        if (products.isEmpty()) {
            products = productsFor(tenantId).stream()
                    .filter(p -> "ACTIVE".equalsIgnoreCase(p.getStatus()))
                    .toList();
        }

        String manufacturerCue = manufacturerNameCue(tenantId);
        List<Map<String, Object>> upserted = new ArrayList<>();
        Instant now = Instant.now();

        if (!dryRun) {
            for (CraProductEntity product : products) {
                CraDocEntity existing = docRepository
                        .findByTenantIdAndProductId(tenantId, product.getId()).orElse(null);
                if (existing != null && !forceSeed) continue;

                CraDocEntity doc = existing != null ? existing : new CraDocEntity();
                if (existing == null) {
                    doc.setId(UUID.randomUUID());
                    doc.setTenantId(tenantId);
                    doc.setCreatedAt(now);
                }
                doc.setRemoteId(product.getRemoteId());
                doc.setProductRemoteId(product.getRemoteId());
                doc.setProductId(product.getId());
                doc.setTitle(product.getName() + " — EU Declaration of Conformity");
                doc.setStatus("DRAFT");
                doc.setManufacturerName(firstNonBlank(product.getManufacturer(), manufacturerCue));
                doc.setProductName(product.getName());
                doc.setProductVersion(product.getVersion());
                doc.setSource(forceSeed ? "SEED" : "SYNC");
                doc.setUpdatedAt(now);
                docRepository.save(doc);
                upserted.add(docView(doc));
            }
        }

        recordRun(tenantId, forceSeed ? "docs-forceSeed" : "docs-sync", dryRun,
                "upserted=" + (dryRun ? 0 : upserted.size()) + ",products=" + productsUpserted, actor);
        auditService.record("CRA_DOC_SYNC", actor, "CraDoc", null,
                "upserted=" + (dryRun ? 0 : upserted.size()), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("productsUpserted", productsUpserted);
        out.put("docsUpserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? List.of() : upserted);
        out.put("wave", 146);
        out.put("cue", dryRun
                ? "CRA DoC sync dry-run — set dryRun:false; forceSeed for lab"
                : "CRA DoC shells seeded for ACTIVE products (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> generate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String productRemoteId = body == null || body.get("productRemoteId") == null
                ? null : String.valueOf(body.get("productRemoteId")).trim();

        List<CraProductEntity> targets = new ArrayList<>();
        if (productRemoteId != null && !productRemoteId.isBlank()) {
            CraProductEntity p = productRepository.findByTenantIdAndRemoteId(tenantId, productRemoteId)
                    .or(() -> productRepository.findByRemoteId(productRemoteId))
                    .orElseThrow(() -> new IllegalArgumentException("CRA product not found: " + productRemoteId));
            targets.add(p);
        } else {
            targets.addAll(activeProducts(tenantId));
            if (targets.isEmpty()) {
                throw new IllegalArgumentException("No ACTIVE CRA products — sync first");
            }
        }

        List<Map<String, Object>> generated = new ArrayList<>();
        Instant now = Instant.now();
        for (CraProductEntity product : targets) {
            Map<String, Object> document = buildDocumentJson(product, tenantId, now);
            if (dryRun) {
                Map<String, Object> preview = new LinkedHashMap<>();
                preview.put("productRemoteId", product.getRemoteId());
                preview.put("manufacturerName", document.get("manufacturerName"));
                preview.put("standardsCount", ((List<?>) document.get("standardsApplied")).size());
                preview.put("status", "DRY_RUN");
                generated.add(preview);
            } else {
                CraDocEntity doc = docRepository
                        .findByTenantIdAndProductId(tenantId, product.getId())
                        .orElseGet(() -> {
                            CraDocEntity d = new CraDocEntity();
                            d.setId(UUID.randomUUID());
                            d.setTenantId(tenantId);
                            d.setProductId(product.getId());
                            d.setRemoteId(product.getRemoteId());
                            d.setProductRemoteId(product.getRemoteId());
                            d.setCreatedAt(now);
                            return d;
                        });

                doc.setTitle(product.getName() + " — EU Declaration of Conformity");
                doc.setStatus("READY");
                doc.setManufacturerName(String.valueOf(document.get("manufacturerName")));
                doc.setProductName(product.getName());
                doc.setProductVersion(product.getVersion());
                try {
                    doc.setStandardsJson(mapper.writeValueAsString(document.get("standardsApplied")));
                    doc.setEssentialRequirementsJson(mapper.writeValueAsString(document.get("essentialRequirements")));
                    doc.setDocumentJson(mapper.writeValueAsString(document));
                    doc.setSummaryJson(mapper.writeValueAsString(document.get("summary")));
                } catch (Exception ignored) {
                }
                doc.setSource("GENERATED");
                doc.setUpdatedAt(now);
                docRepository.save(doc);
                generated.add(docView(doc));
            }
        }

        recordRun(tenantId, dryRun ? "doc-generate-dryRun" : "doc-generate", dryRun,
                "generated=" + generated.size(), actor);
        auditService.record("CRA_DOC_GENERATE", actor, "CraDoc", null,
                "generated=" + generated.size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("generated", dryRun ? 0 : generated.size());
        out.put("items", generated);
        out.put("wave", 146);
        out.put("cue", dryRun
                ? "Would generate CRA EU Declaration of Conformity"
                : "DoC generated (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> sign(UUID docId, Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        CraDocEntity doc = docRepository.findById(docId)
                .orElseThrow(() -> new IllegalArgumentException("DoC not found"));

        String signatoryName = body != null && body.get("signatoryName") != null
                ? String.valueOf(body.get("signatoryName")).trim()
                : "Lab Signatory";
        String signatoryRole = body != null && body.get("signatoryRole") != null
                ? String.valueOf(body.get("signatoryRole")).trim()
                : "Authorised Representative";
        String place = body != null && body.get("place") != null
                ? String.valueOf(body.get("place")).trim()
                : "Brussels, Belgium";

        Instant now = Instant.now();
        Map<String, Object> signedDoc = null;
        if (!dryRun) {
            doc.setStatus("SIGNED");
            doc.setSignatoryName(signatoryName);
            doc.setSignatoryRole(signatoryRole);
            doc.setPlace(place);
            doc.setSignedAt(now);
            doc.setUpdatedAt(now);

            if (doc.getDocumentJson() != null && !doc.getDocumentJson().isBlank()) {
                try {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> document = mapper.readValue(doc.getDocumentJson(), Map.class);
                    Map<String, Object> signatory = new LinkedHashMap<>();
                    signatory.put("name", signatoryName);
                    signatory.put("role", signatoryRole);
                    signatory.put("place", place);
                    signatory.put("signedAt", now.toString());
                    signatory.put("signatureType", "LAB_CUE");
                    signatory.put("cue", "Lab signature cue only — NOT eIDAS qualified / NOT crypto seal (Wave 137 capsules separate)");
                    document.put("signatory", signatory);
                    document.put("status", "SIGNED");
                    doc.setDocumentJson(mapper.writeValueAsString(document));
                    signedDoc = document;
                } catch (Exception ignored) {
                }
            }
            docRepository.save(doc);
        }

        recordRun(tenantId, dryRun ? "doc-sign-dryRun" : "doc-sign", dryRun,
                "docId=" + docId, actor);
        auditService.record("CRA_DOC_SIGN", actor, "CraDoc", docId.toString(),
                dryRun ? "dry-run" : "signed", tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("id", docId.toString());
        out.put("status", dryRun ? doc.getStatus() : "SIGNED");
        out.put("signatoryName", signatoryName);
        out.put("signatoryRole", signatoryRole);
        out.put("place", place);
        out.put("signedAt", dryRun ? null : now.toString());
        if (signedDoc != null) out.put("document", signedDoc);
        out.put("wave", 146);
        out.put("cue", dryRun
                ? "Would mark DoC SIGNED (lab signature cue — NOT eIDAS / NOT crypto seal)"
                : "DoC signed — lab signature cue only (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getDoc(UUID docId, UUID tenantId) {
        CraDocEntity doc = docRepository.findById(docId)
                .orElseThrow(() -> new IllegalArgumentException("DoC not found"));
        Map<String, Object> out = docView(doc);
        if (doc.getDocumentJson() != null && !doc.getDocumentJson().isBlank()) {
            try {
                out.put("document", mapper.readValue(doc.getDocumentJson(), Map.class));
            } catch (Exception ex) {
                out.put("documentRaw", doc.getDocumentJson());
            }
        }
        out.put("wave", 146);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportDoc(UUID docId, UUID tenantId) {
        CraDocEntity doc = docRepository.findById(docId)
                .orElseThrow(() -> new IllegalArgumentException("DoC not found"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", doc.getId().toString());
        out.put("productRemoteId", doc.getProductRemoteId());
        out.put("productId", doc.getProductId() == null ? null : doc.getProductId().toString());
        out.put("title", doc.getTitle());
        out.put("status", doc.getStatus());
        out.put("manufacturerName", doc.getManufacturerName());
        out.put("productName", doc.getProductName());
        out.put("productVersion", doc.getProductVersion());
        out.put("signatoryName", doc.getSignatoryName());
        out.put("signatoryRole", doc.getSignatoryRole());
        out.put("place", doc.getPlace());
        out.put("signedAt", doc.getSignedAt() == null ? null : doc.getSignedAt().toString());
        if (doc.getDocumentJson() != null && !doc.getDocumentJson().isBlank()) {
            try {
                out.put("export", mapper.readValue(doc.getDocumentJson(), Map.class));
            } catch (Exception ex) {
                out.put("exportRaw", doc.getDocumentJson());
            }
        }
        out.put("wave", 146);
        out.put("cue", "Auditor export — " + CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<CraDocEntity> docs = docsFor(tenantId);
        List<CraProductEntity> active = activeProducts(tenantId);
        int signed = 0, ready = 0, draft = 0;
        List<Map<String, Object>> gaps = new ArrayList<>();

        for (CraDocEntity d : docs) {
            switch (nullToEmpty(d.getStatus())) {
                case "SIGNED" -> signed++;
                case "READY" -> ready++;
                default -> draft++;
            }
            if (!"SIGNED".equals(d.getStatus())) {
                Map<String, Object> gap = new LinkedHashMap<>();
                gap.put("docId", d.getId().toString());
                gap.put("productRemoteId", d.getProductRemoteId());
                gap.put("status", d.getStatus());
                gap.put("title", d.getTitle());
                gaps.add(gap);
            }
        }

        int productsWithoutDoc = 0;
        for (CraProductEntity p : active) {
            boolean hasDoc = docs.stream().anyMatch(d -> p.getId().equals(d.getProductId()));
            if (!hasDoc) {
                productsWithoutDoc++;
                Map<String, Object> gap = new LinkedHashMap<>();
                gap.put("productRemoteId", p.getRemoteId());
                gap.put("productName", p.getName());
                gap.put("status", "MISSING_DOC");
                gaps.add(gap);
            }
        }

        double score = active.isEmpty() ? 0.0
                : Math.round(100.0 * signed / active.size() * 10.0) / 10.0;

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("docs", docs.size());
        out.put("activeProducts", active.size());
        out.put("signed", signed);
        out.put("ready", ready);
        out.put("draft", draft);
        out.put("productsWithoutDoc", productsWithoutDoc);
        out.put("gaps", gaps.subList(0, Math.min(20, gaps.size())));
        out.put("gapCount", gaps.size());
        out.put("wave", 146);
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

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped", dryRun,
                "sync=" + sync.get("docsUpserted") + ",generated=" + generate.get("generated"), actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("docsUpserted", sync.get("docsUpserted"));
        out.put("docsGenerated", generate.get("generated"));
        out.put("readiness", dryRun ? Map.of("cue", "dry-run — evaluate after commit") : readiness(tenantId));
        out.put("wave", 146);
        out.put("cue", dryRun
                ? "Would sync+generate CRA DoCs"
                : "CRA DoC pull-mapped complete (" + CUE + ")");
        return out;
    }

    private Map<String, Object> buildDocumentJson(CraProductEntity product, UUID tenantId, Instant now) {
        String manufacturer = firstNonBlank(product.getManufacturer(), manufacturerNameCue(tenantId));
        Map<String, Object> dossierCue = dossierCompletenessCue(product, tenantId);

        Map<String, Object> productIdentification = new LinkedHashMap<>();
        productIdentification.put("remoteId", product.getRemoteId());
        productIdentification.put("name", product.getName());
        productIdentification.put("version", product.getVersion());
        productIdentification.put("productType", product.getProductType());
        productIdentification.put("ceMarking", product.isCeMarking());

        Map<String, Object> manufacturerIdentity = new LinkedHashMap<>();
        manufacturerIdentity.put("name", manufacturer);
        manufacturerIdentity.put("transparencyOrgCue", manufacturerNameCue(tenantId));

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("standardsCount", DEFAULT_STANDARDS.size());
        summary.put("essentialRequirementsCount", ESSENTIAL_REQUIREMENTS.size());
        summary.put("dossierCompletenessPercent", dossierCue.get("completenessPercent"));
        summary.put("readyToSign", dossierCue.get("completenessPercent") instanceof Number n && n.intValue() >= 50);

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("wave", 146);
        document.put("framework", "EU CRA Declaration of Conformity");
        document.put("generatedAt", now.toString());
        document.put("cue", CUE);
        document.put("status", "READY");
        document.put("manufacturerName", manufacturer);
        document.put("manufacturerIdentity", manufacturerIdentity);
        document.put("productIdentification", productIdentification);
        document.put("essentialRequirements", ESSENTIAL_REQUIREMENTS);
        document.put("standardsApplied", DEFAULT_STANDARDS);
        document.put("dossierCue", dossierCue);
        document.put("conformityStatement",
                "The manufacturer declares under sole responsibility that the product "
                        + product.getName() + " (" + product.getVersion() + ") "
                        + "is in conformity with the essential requirements of Regulation (EU) 2024/2847 "
                        + "(Cyber Resilience Act) and the harmonised standards listed below.");
        document.put("summary", summary);
        return document;
    }

    private Map<String, Object> dossierCompletenessCue(CraProductEntity product, UUID tenantId) {
        CraTechnicalDossierService dossierService = dossierServiceProvider.getIfAvailable();
        if (dossierService == null) {
            return Map.of("available", false, "completenessPercent", 0);
        }
        try {
            Map<String, Object> readiness = dossierService.readiness(tenantId);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("available", true);
            out.put("wave", 141);
            out.put("scorePercent", readiness.get("scorePercent"));
            out.put("completenessPercent", readiness.get("scorePercent"));
            out.put("dossiers", readiness.get("dossiers"));
            return out;
        } catch (Exception ex) {
            return Map.of("available", false, "completenessPercent", 0, "error", ex.getMessage());
        }
    }

    private String manufacturerNameCue(UUID tenantId) {
        if (transparencyService == null) return "VulnScan GmbH";
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> config = (Map<String, Object>) transparencyService.getConfig(tenantId).get("config");
            if (config != null && config.get("orgName") != null) {
                return String.valueOf(config.get("orgName"));
            }
        } catch (Exception ignored) {
        }
        return "VulnScan GmbH";
    }

    private Map<String, Object> docView(CraDocEntity d) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", d.getId().toString());
        out.put("tenantId", d.getTenantId() == null ? null : d.getTenantId().toString());
        out.put("remoteId", d.getRemoteId());
        out.put("productRemoteId", d.getProductRemoteId());
        out.put("productId", d.getProductId() == null ? null : d.getProductId().toString());
        out.put("title", d.getTitle());
        out.put("status", d.getStatus());
        out.put("manufacturerName", d.getManufacturerName());
        out.put("productName", d.getProductName());
        out.put("productVersion", d.getProductVersion());
        out.put("signatoryName", d.getSignatoryName());
        out.put("signatoryRole", d.getSignatoryRole());
        out.put("place", d.getPlace());
        out.put("signedAt", d.getSignedAt() == null ? null : d.getSignedAt().toString());
        out.put("source", d.getSource());
        out.put("createdAt", d.getCreatedAt().toString());
        out.put("updatedAt", d.getUpdatedAt() == null ? null : d.getUpdatedAt().toString());
        return out;
    }

    private List<CraProductEntity> activeProducts(UUID tenantId) {
        List<CraProductEntity> out = new ArrayList<>();
        for (CraProductEntity p : productsFor(tenantId)) {
            if ("ACTIVE".equalsIgnoreCase(p.getStatus())) {
                out.add(p);
            }
        }
        return out;
    }

    private List<CraProductEntity> productsFor(UUID tenantId) {
        return tenantId == null
                ? productRepository.findAllByOrderByNameAsc()
                : productRepository.findByTenantIdOrderByNameAsc(tenantId);
    }

    private List<CraDocEntity> docsFor(UUID tenantId) {
        return tenantId == null
                ? docRepository.findAllByOrderByCreatedAtDesc()
                : docRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CraDocSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraDocSyncRunEntity r : runs) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("mode", r.getMode());
            row.put("dryRun", r.isDryRun());
            row.put("detail", r.getDetail());
            row.put("createdAt", r.getCreatedAt().toString());
            items.add(row);
            if (items.size() >= limit) break;
        }
        return items;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, String detail, String actor) {
        CraDocSyncRunEntity run = new CraDocSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) return a;
        return b == null ? "" : b;
    }
}
