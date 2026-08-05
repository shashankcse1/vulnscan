package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraDocEntity;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CraPublicDocEntity;
import com.vulnscan.core.entity.CraPublicDocSyncRunEntity;
import com.vulnscan.core.repository.CraDocRepository;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CraPublicDocRepository;
import com.vulnscan.core.repository.CraPublicDocSyncRunRepository;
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
 * Wave 151 — CRA public Declaration of Conformity (DoC) download lite.
 * Anonymous public GET of SIGNED DoC JSON for ACTIVE products —
 * not notified-body portal / not eIDAS / not legal filing SaaS.
 */
@Service
public class CraPublicDocService {

    public static final String CUE =
            "CRA public DoC download lite — not notified-body portal / not eIDAS / not legal filing SaaS";

    private static final List<String> SEED_PRODUCTS = List.of("vulnscan-server", "edge-gateway-fw");

    private final CraPublicDocRepository publicDocRepository;
    private final CraPublicDocSyncRunRepository syncRunRepository;
    private final CraProductRepository productRepository;
    private final CraDocRepository docRepository;
    private final CraNis2EvidenceService evidenceService;
    private final ObjectProvider<CraDeclarationOfConformityService> docServiceProvider;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public CraPublicDocService(CraPublicDocRepository publicDocRepository,
                                 CraPublicDocSyncRunRepository syncRunRepository,
                                 CraProductRepository productRepository,
                                 CraDocRepository docRepository,
                                 @Autowired(required = false) CraNis2EvidenceService evidenceService,
                                 ObjectProvider<CraDeclarationOfConformityService> docServiceProvider,
                                 AuditService auditService) {
        this.publicDocRepository = publicDocRepository;
        this.syncRunRepository = syncRunRepository;
        this.productRepository = productRepository;
        this.docRepository = docRepository;
        this.evidenceService = evidenceService;
        this.docServiceProvider = docServiceProvider;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPublished(UUID tenantId) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraPublicDocEntity e : publishedFor(tenantId)) {
            items.add(listView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 151);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getPublishedDocument(String productRemoteId, UUID tenantId) {
        String rid = productRemoteId == null ? "" : productRemoteId.trim();
        CraPublicDocEntity e = resolvePublished(rid, tenantId)
                .orElseThrow(() -> new IllegalArgumentException("Published DoC not found"));
        CraProductEntity product = requireActiveProduct(rid, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("remoteId", e.getRemoteId());
        out.put("productRemoteId", e.getProductRemoteId());
        out.put("manufacturerName", e.getManufacturerName());
        out.put("productName", e.getProductName() != null ? e.getProductName() : product.getName());
        out.put("productVersion", e.getProductVersion() != null ? e.getProductVersion() : product.getVersion());
        out.put("signedAt", e.getSignedAt() == null ? null : e.getSignedAt().toString());
        out.put("publicToken", e.getPublicToken());
        out.put("publishedAt", e.getPublishedAt() == null ? null : e.getPublishedAt().toString());
        out.put("document", parseDocument(e.getDocumentJson()));
        out.put("wave", 151);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CraPublicDocEntity> all = docsFor(tenantId);
        int published = 0, draft = 0;
        Instant lastPublished = null;
        for (CraPublicDocEntity e : all) {
            if (e.isPublished()) {
                published++;
                if (lastPublished == null || (e.getPublishedAt() != null && e.getPublishedAt().isAfter(lastPublished))) {
                    lastPublished = e.getPublishedAt();
                }
            } else {
                draft++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("published", published);
        out.put("draft", draft);
        out.put("lastPublishedAt", lastPublished == null ? null : lastPublished.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 151);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        if (!dryRun && forceSeed) {
            ensureSignedDocs(tenantId, actor);
        }

        int upserted = 0;
        if (!dryRun) {
            for (String remoteId : SEED_PRODUCTS) {
                if (!isActiveProduct(remoteId, tenantId)) continue;
                if (upsertFromSignedDoc(remoteId, tenantId, forceSeed)) {
                    upserted++;
                }
            }
            recordSyncRun(tenantId, "SYNC", false, upserted, 0,
                    "forceSeed=" + forceSeed, actor);
            auditService.record("CRA_PUBLIC_DOC_SYNC", actor, "CraPublicDoc",
                    "batch", "upserted=" + upserted + " forceSeed=" + forceSeed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("upserted", dryRun ? 0 : upserted);
        out.put("seedProducts", SEED_PRODUCTS);
        out.put("wave", 151);
        out.put("cue", dryRun ? "Would seed CRA public DoC documents for ACTIVE products" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> publish(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String productRemoteId = body == null || body.get("productRemoteId") == null
                ? null : String.valueOf(body.get("productRemoteId")).trim();

        int published = 0;
        List<String> publishedIds = new ArrayList<>();
        if (!dryRun) {
            if (productRemoteId != null && !productRemoteId.isBlank()) {
                if (publishOne(productRemoteId, tenantId)) {
                    published = 1;
                    publishedIds.add(productRemoteId);
                }
            } else {
                for (CraPublicDocEntity e : docsFor(tenantId)) {
                    if (!e.isPublished() && isActiveProduct(e.getProductRemoteId(), tenantId)) {
                        if (publishEntity(e)) {
                            published++;
                            publishedIds.add(e.getProductRemoteId());
                        }
                    }
                }
            }
            recordSyncRun(tenantId, "PUBLISH", false, 0, published,
                    "products=" + publishedIds, actor);
            auditService.record("CRA_PUBLIC_DOC_PUBLISH", actor, "CraPublicDoc",
                    productRemoteId == null ? "all" : productRemoteId,
                    "published=" + published + " dryRun=false", tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("published", dryRun ? 0 : published);
        out.put("productRemoteIds", dryRun ? List.of() : publishedIds);
        out.put("wave", 151);
        out.put("cue", dryRun ? "Would publish CRA public DoC documents" : CUE);
        return out;
    }

    // --- helpers ---

    private void ensureSignedDocs(UUID tenantId, String actor) {
        if (evidenceService != null) {
            evidenceService.syncProducts(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
        CraDeclarationOfConformityService docService = docServiceProvider.getIfAvailable();
        if (docService == null) return;

        docService.sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        docService.generate(Map.of("dryRun", false), tenantId, actor);

        for (String remoteId : SEED_PRODUCTS) {
            docRepository.findByTenantIdAndProductRemoteId(tenantId, remoteId)
                    .or(() -> docRepository.findAllByOrderByCreatedAtDesc().stream()
                            .filter(d -> remoteId.equals(d.getProductRemoteId()))
                            .findFirst())
                    .filter(d -> !"SIGNED".equals(d.getStatus()))
                    .ifPresent(d -> docService.sign(d.getId(),
                            Map.of("dryRun", false,
                                    "signatoryName", "Public DoC Signatory",
                                    "signatoryRole", "Authorised Representative",
                                    "place", "Brussels, Belgium"),
                            tenantId, actor));
        }
    }

    private boolean upsertFromSignedDoc(String remoteId, UUID tenantId, boolean forceSeed) {
        CraPublicDocEntity e = publicDocRepository.findByTenantIdAndProductRemoteId(tenantId, remoteId)
                .or(() -> publicDocRepository.findByProductRemoteId(remoteId))
                .orElseGet(CraPublicDocEntity::new);

        if (e.getId() != null && !forceSeed && "SEED".equals(e.getSource())) {
            return false;
        }

        CraDocEntity signedDoc = resolveSignedDoc(remoteId, tenantId).orElse(null);
        CraProductEntity product = productRepository.findByTenantIdAndRemoteId(tenantId, remoteId)
                .or(() -> productRepository.findByRemoteId(remoteId))
                .orElse(null);

        Map<String, Object> publicDoc;
        String source;
        UUID docId = null;
        String manufacturer = null;
        String productName = null;
        String productVersion = null;
        Instant signedAt = null;

        if (signedDoc != null && "SIGNED".equals(signedDoc.getStatus())) {
            publicDoc = redactForPublic(signedDoc);
            source = "MAPPED";
            docId = signedDoc.getId();
            manufacturer = signedDoc.getManufacturerName();
            productName = signedDoc.getProductName();
            productVersion = signedDoc.getProductVersion();
            signedAt = signedDoc.getSignedAt();
        } else if (product != null) {
            publicDoc = buildSeedDocument(product, tenantId);
            source = "SEED";
            manufacturer = product.getManufacturer() != null ? product.getManufacturer() : "VulnScan GmbH";
            productName = product.getName();
            productVersion = product.getVersion();
            signedAt = Instant.now();
        } else {
            return false;
        }

        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
        }
        e.setTenantId(tenantId);
        e.setProductRemoteId(remoteId);
        e.setDocId(docId);
        e.setRemoteId(remoteId + "-doc-public");
        e.setManufacturerName(manufacturer);
        e.setProductName(productName);
        e.setProductVersion(productVersion);
        e.setSignedAt(signedAt);
        e.setDocumentJson(toJson(publicDoc));
        e.setSource(source);
        if (e.getPublicToken() == null || e.getPublicToken().isBlank()) {
            e.setPublicToken(shortToken());
        }
        publicDocRepository.save(e);
        return true;
    }

    private java.util.Optional<CraDocEntity> resolveSignedDoc(String remoteId, UUID tenantId) {
        java.util.Optional<CraDocEntity> byTenant = docRepository.findByTenantIdAndProductRemoteId(tenantId, remoteId);
        if (byTenant.isPresent()) return byTenant;
        return docRepository.findAllByOrderByCreatedAtDesc().stream()
                .filter(d -> remoteId.equals(d.getProductRemoteId()))
                .findFirst();
    }

    private Map<String, Object> redactForPublic(CraDocEntity doc) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("wave", 151);
        out.put("framework", "EU CRA Declaration of Conformity");
        out.put("status", "SIGNED");
        out.put("cue", CUE);
        out.put("manufacturerName", doc.getManufacturerName());
        out.put("productName", doc.getProductName());
        out.put("productVersion", doc.getProductVersion());
        out.put("productRemoteId", doc.getProductRemoteId());
        out.put("signedAt", doc.getSignedAt() == null ? null : doc.getSignedAt().toString());

        if (doc.getDocumentJson() != null && !doc.getDocumentJson().isBlank()) {
            try {
                @SuppressWarnings("unchecked")
                Map<String, Object> full = mapper.readValue(doc.getDocumentJson(), Map.class);
                if (full.get("manufacturerIdentity") != null) {
                    out.put("manufacturerIdentity", full.get("manufacturerIdentity"));
                }
                if (full.get("productIdentification") != null) {
                    out.put("productIdentification", full.get("productIdentification"));
                }
                if (full.get("essentialRequirements") != null) {
                    out.put("essentialRequirements", full.get("essentialRequirements"));
                }
                if (full.get("standardsApplied") != null) {
                    out.put("standardsApplied", full.get("standardsApplied"));
                }
                if (full.get("conformityStatement") != null) {
                    out.put("conformityStatement", full.get("conformityStatement"));
                }
                if (full.get("signatory") != null) {
                    out.put("signatory", full.get("signatory"));
                }
            } catch (Exception ignored) {
            }
        }

        if (!out.containsKey("signatory") && doc.getSignatoryName() != null) {
            Map<String, Object> signatory = new LinkedHashMap<>();
            signatory.put("name", doc.getSignatoryName());
            signatory.put("role", doc.getSignatoryRole());
            signatory.put("place", doc.getPlace());
            signatory.put("signedAt", doc.getSignedAt() == null ? null : doc.getSignedAt().toString());
            signatory.put("signatureType", "LAB_CUE");
            signatory.put("cue", "Lab signature cue only — NOT eIDAS qualified");
            out.put("signatory", signatory);
        }
        return out;
    }

    private Map<String, Object> buildSeedDocument(CraProductEntity product, UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("wave", 151);
        out.put("framework", "EU CRA Declaration of Conformity");
        out.put("status", "SIGNED");
        out.put("cue", CUE);
        out.put("manufacturerName", product.getManufacturer() != null ? product.getManufacturer() : "VulnScan GmbH");
        out.put("productName", product.getName());
        out.put("productVersion", product.getVersion());
        out.put("productRemoteId", product.getRemoteId());
        out.put("signedAt", Instant.now().toString());

        Map<String, Object> productIdentification = new LinkedHashMap<>();
        productIdentification.put("remoteId", product.getRemoteId());
        productIdentification.put("name", product.getName());
        productIdentification.put("version", product.getVersion());
        out.put("productIdentification", productIdentification);

        out.put("standardsApplied", List.of(
                Map.of("code", "EN 303 645", "title", "Cyber Security for Consumer IoT Baseline Requirements"),
                Map.of("code", "EU CRA (Regulation (EU) 2024/2847)", "title", "Cyber Resilience Act essential requirements")
        ));
        out.put("conformityStatement",
                "The manufacturer declares under sole responsibility that the product "
                        + product.getName() + " (" + product.getVersion() + ") "
                        + "is in conformity with the essential requirements of Regulation (EU) 2024/2847.");

        Map<String, Object> signatory = new LinkedHashMap<>();
        signatory.put("name", "Public DoC Signatory");
        signatory.put("role", "Authorised Representative");
        signatory.put("place", "Brussels, Belgium");
        signatory.put("signedAt", Instant.now().toString());
        signatory.put("signatureType", "LAB_CUE");
        signatory.put("cue", "Lab signature cue only — NOT eIDAS qualified");
        out.put("signatory", signatory);
        return out;
    }

    private boolean publishOne(String productRemoteId, UUID tenantId) {
        CraPublicDocEntity e = publicDocRepository.findByTenantIdAndProductRemoteId(tenantId, productRemoteId)
                .or(() -> publicDocRepository.findByProductRemoteId(productRemoteId))
                .orElseThrow(() -> new IllegalArgumentException("Public DoC not found — sync first"));
        if (!isActiveProduct(productRemoteId, tenantId)) {
            throw new IllegalArgumentException("Product not ACTIVE");
        }
        return publishEntity(e);
    }

    private boolean publishEntity(CraPublicDocEntity e) {
        if (e.isPublished()) return false;
        e.setPublished(true);
        e.setPublishedAt(Instant.now());
        if (e.getPublicToken() == null || e.getPublicToken().isBlank()) {
            e.setPublicToken(shortToken());
        }
        publicDocRepository.save(e);
        return true;
    }

    private Map<String, Object> listView(CraPublicDocEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", e.getRemoteId());
        m.put("productRemoteId", e.getProductRemoteId());
        m.put("manufacturerName", e.getManufacturerName());
        m.put("productName", e.getProductName());
        m.put("productVersion", e.getProductVersion());
        m.put("signedAt", e.getSignedAt() == null ? null : e.getSignedAt().toString());
        m.put("publishedAt", e.getPublishedAt() == null ? null : e.getPublishedAt().toString());
        return m;
    }

    private Object parseDocument(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return mapper.readValue(json, Object.class);
        } catch (JsonProcessingException e) {
            return Map.of("raw", json);
        }
    }

    private java.util.Optional<CraPublicDocEntity> resolvePublished(String remoteId, UUID tenantId) {
        if (tenantId != null) {
            return publicDocRepository.findByTenantIdAndProductRemoteId(tenantId, remoteId)
                    .filter(CraPublicDocEntity::isPublished)
                    .or(() -> publicDocRepository.findByProductRemoteId(remoteId)
                            .filter(CraPublicDocEntity::isPublished));
        }
        return publicDocRepository.findByProductRemoteId(remoteId).filter(CraPublicDocEntity::isPublished);
    }

    private List<CraPublicDocEntity> publishedFor(UUID tenantId) {
        if (tenantId == null) return publicDocRepository.findByPublishedTrueOrderByProductRemoteIdAsc();
        List<CraPublicDocEntity> t = publicDocRepository.findByTenantIdAndPublishedTrueOrderByProductRemoteIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return publicDocRepository.findByPublishedTrueOrderByProductRemoteIdAsc();
    }

    private List<CraPublicDocEntity> docsFor(UUID tenantId) {
        if (tenantId == null) return publicDocRepository.findAllByOrderByProductRemoteIdAsc();
        List<CraPublicDocEntity> t = publicDocRepository.findByTenantIdOrderByProductRemoteIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return publicDocRepository.findAllByOrderByProductRemoteIdAsc();
    }

    private boolean isActiveProduct(String remoteId, UUID tenantId) {
        return productRepository.findByTenantIdAndRemoteId(tenantId, remoteId)
                .or(() -> productRepository.findByRemoteId(remoteId))
                .map(p -> "ACTIVE".equalsIgnoreCase(p.getStatus()))
                .orElse(false);
    }

    private CraProductEntity requireActiveProduct(String remoteId, UUID tenantId) {
        CraProductEntity p = (tenantId == null
                ? productRepository.findByRemoteId(remoteId)
                : productRepository.findByTenantIdAndRemoteId(tenantId, remoteId)
                        .or(() -> productRepository.findByRemoteId(remoteId)))
                .orElseThrow(() -> new IllegalArgumentException("Product not found"));
        if (!"ACTIVE".equalsIgnoreCase(p.getStatus())) {
            throw new IllegalArgumentException("Product not found");
        }
        return p;
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CraPublicDocSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CraPublicDocSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("published", r.getPublished());
            m.put("detail", r.getDetail());
            m.put("createdAt", r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private void recordSyncRun(UUID tenantId, String mode, boolean dryRun,
                               int upserted, int published, String detail, String actor) {
        CraPublicDocSyncRunEntity r = new CraPublicDocSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setPublished(published);
        r.setDetail(detail);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private String shortToken() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    }

    private String toJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("json encode failed", e);
        }
    }
}
