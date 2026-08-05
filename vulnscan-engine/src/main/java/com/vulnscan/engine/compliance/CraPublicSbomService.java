package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CraPublicSbomEntity;
import com.vulnscan.core.entity.CraPublicSbomSyncRunEntity;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CraPublicSbomRepository;
import com.vulnscan.core.repository.CraPublicSbomSyncRunRepository;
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
 * Wave 143 — CRA Art.20 public product SBOM download lite.
 * CycloneDX/SPDX-ish JSON for ACTIVE products via anonymous public API —
 * not full SBOM exchange network / not Dependency-Track SaaS.
 */
@Service
public class CraPublicSbomService {

    public static final String CUE =
            "CRA public SBOM download lite — not full SBOM exchange network / not Dependency-Track SaaS";

    private final CraPublicSbomRepository sbomRepository;
    private final CraPublicSbomSyncRunRepository syncRunRepository;
    private final CraProductRepository productRepository;
    private final CraNis2EvidenceService evidenceService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public CraPublicSbomService(CraPublicSbomRepository sbomRepository,
                                CraPublicSbomSyncRunRepository syncRunRepository,
                                CraProductRepository productRepository,
                                @Autowired(required = false) CraNis2EvidenceService evidenceService,
                                AuditService auditService) {
        this.sbomRepository = sbomRepository;
        this.syncRunRepository = syncRunRepository;
        this.productRepository = productRepository;
        this.evidenceService = evidenceService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPublished(UUID tenantId) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraPublicSbomEntity e : publishedFor(tenantId)) {
            items.add(listView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 143);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getPublishedDocument(String productRemoteId, UUID tenantId) {
        String rid = productRemoteId == null ? "" : productRemoteId.trim();
        CraPublicSbomEntity e = resolvePublished(rid, tenantId)
                .orElseThrow(() -> new IllegalArgumentException("Published SBOM not found"));
        CraProductEntity product = requireActiveProduct(rid, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("productRemoteId", e.getProductRemoteId());
        out.put("productName", product.getName());
        out.put("format", e.getFormat());
        out.put("version", e.getVersion());
        out.put("componentCount", e.getComponentCount());
        out.put("publicToken", e.getPublicToken());
        out.put("publishedAt", e.getPublishedAt() == null ? null : e.getPublishedAt().toString());
        out.put("document", parseDocument(e.getDocumentJson()));
        out.put("wave", 143);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CraPublicSbomEntity> all = sbomsFor(tenantId);
        int published = 0, draft = 0, components = 0;
        Instant lastPublished = null;
        for (CraPublicSbomEntity e : all) {
            if (e.isPublished()) {
                published++;
                components += e.getComponentCount();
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
        out.put("totalComponents", components);
        out.put("lastPublishedAt", lastPublished == null ? null : lastPublished.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 143);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        if (!dryRun && evidenceService != null && forceSeed) {
            Map<String, Object> syncBody = new LinkedHashMap<>();
            syncBody.put("forceSeed", true);
            syncBody.put("dryRun", false);
            evidenceService.syncProducts(syncBody, tenantId, actor);
        }

        int upserted = 0;
        List<Map<String, Object>> seeded = seedSpecs();
        if (!dryRun) {
            for (Map<String, Object> spec : seeded) {
                String remoteId = String.valueOf(spec.get("productRemoteId"));
                if (!isActiveProduct(remoteId, tenantId)) continue;
                upserted += upsertSeed(spec, tenantId, forceSeed) ? 1 : 0;
            }
            recordSyncRun(tenantId, "SYNC", false, upserted, 0,
                    "forceSeed=" + forceSeed, actor);
            auditService.record("CRA_PUBLIC_SBOM_SYNC", actor, "CraPublicSbom",
                    "batch", "upserted=" + upserted + " forceSeed=" + forceSeed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("upserted", dryRun ? 0 : upserted);
        out.put("seedProducts", seeded.stream().map(s -> s.get("productRemoteId")).toList());
        out.put("wave", 143);
        out.put("cue", dryRun ? "Would seed CRA public SBOM documents for ACTIVE products" : CUE);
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
                for (CraPublicSbomEntity e : sbomsFor(tenantId)) {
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
            auditService.record("CRA_PUBLIC_SBOM_PUBLISH", actor, "CraPublicSbom",
                    productRemoteId == null ? "all" : productRemoteId,
                    "published=" + published + " dryRun=false", tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("published", dryRun ? 0 : published);
        out.put("productRemoteIds", dryRun ? List.of() : publishedIds);
        out.put("wave", 143);
        out.put("cue", dryRun ? "Would publish CRA public SBOM documents" : CUE);
        return out;
    }

    // --- helpers ---

    private boolean upsertSeed(Map<String, Object> spec, UUID tenantId, boolean forceSeed) {
        String remoteId = String.valueOf(spec.get("productRemoteId"));
        CraPublicSbomEntity e = sbomRepository.findByTenantIdAndProductRemoteId(tenantId, remoteId)
                .or(() -> sbomRepository.findByProductRemoteId(remoteId))
                .orElseGet(CraPublicSbomEntity::new);

        if (e.getId() != null && !forceSeed && "SEED".equals(e.getSource())) {
            return false;
        }

        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
        }
        e.setTenantId(tenantId);
        e.setProductRemoteId(remoteId);
        e.setFormat(String.valueOf(spec.get("format")));
        e.setVersion(String.valueOf(spec.get("version")));
        Map<String, Object> doc = buildDocument(spec);
        e.setDocumentJson(toJson(doc));
        e.setComponentCount(componentCount(doc, String.valueOf(spec.get("format"))));
        e.setSource("SEED");
        e.setUpdatedAt(Instant.now());
        if (e.getPublicToken() == null || e.getPublicToken().isBlank()) {
            e.setPublicToken(shortToken());
        }
        sbomRepository.save(e);
        return true;
    }

    private boolean publishOne(String productRemoteId, UUID tenantId) {
        CraPublicSbomEntity e = sbomRepository.findByTenantIdAndProductRemoteId(tenantId, productRemoteId)
                .or(() -> sbomRepository.findByProductRemoteId(productRemoteId))
                .orElseThrow(() -> new IllegalArgumentException("SBOM not found — sync first"));
        if (!isActiveProduct(productRemoteId, tenantId)) {
            throw new IllegalArgumentException("Product not ACTIVE");
        }
        return publishEntity(e);
    }

    private boolean publishEntity(CraPublicSbomEntity e) {
        if (e.isPublished()) return false;
        e.setPublished(true);
        e.setPublishedAt(Instant.now());
        if (e.getPublicToken() == null || e.getPublicToken().isBlank()) {
            e.setPublicToken(shortToken());
        }
        e.setUpdatedAt(Instant.now());
        sbomRepository.save(e);
        return true;
    }

    private List<Map<String, Object>> seedSpecs() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(spec("vulnscan-server", "CYCLONEDX", "1.0.0",
                "spring-boot", "3.2.0", "postgresql", "42.7.1", "jackson-databind", "2.16.1",
                "hibernate-core", "6.4.1", "flyway-core", "10.4.1"));
        out.add(spec("edge-gateway-fw", "SPDX", "2.4.1",
                "freertos", "10.5.1", "mbedtls", "3.5.1", "lwip", "2.1.3",
                "modbus-stack", "1.6.0", "openssl", "3.0.12"));
        return out;
    }

    private Map<String, Object> spec(String productRemoteId, String format, String version,
                                     String... nameVersionPairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("productRemoteId", productRemoteId);
        m.put("format", format);
        m.put("version", version);
        List<Map<String, String>> components = new ArrayList<>();
        for (int i = 0; i + 1 < nameVersionPairs.length; i += 2) {
            Map<String, String> c = new LinkedHashMap<>();
            c.put("name", nameVersionPairs[i]);
            c.put("version", nameVersionPairs[i + 1]);
            components.add(c);
        }
        m.put("components", components);
        return m;
    }

    private Map<String, Object> buildDocument(Map<String, Object> spec) {
        String format = String.valueOf(spec.get("format")).toUpperCase(Locale.ROOT);
        String productRemoteId = String.valueOf(spec.get("productRemoteId"));
        String version = String.valueOf(spec.get("version"));
        @SuppressWarnings("unchecked")
        List<Map<String, String>> components = (List<Map<String, String>>) spec.get("components");

        if ("SPDX".equals(format)) {
            Map<String, Object> doc = new LinkedHashMap<>();
            doc.put("spdxVersion", "SPDX-2.3");
            doc.put("dataLicense", "CC0-1.0");
            doc.put("SPDXID", "SPDXRef-DOCUMENT");
            doc.put("name", productRemoteId + "-sbom");
            doc.put("documentNamespace", "https://vulnscan.local/sbom/" + productRemoteId + "/" + version);
            List<Map<String, Object>> packages = new ArrayList<>();
            for (Map<String, String> c : components) {
                Map<String, Object> pkg = new LinkedHashMap<>();
                pkg.put("SPDXID", "SPDXRef-Package-" + c.get("name"));
                pkg.put("name", c.get("name"));
                pkg.put("versionInfo", c.get("version"));
                pkg.put("downloadLocation", "NOASSERTION");
                packages.add(pkg);
            }
            doc.put("packages", packages);
            doc.put("wave", 143);
            doc.put("cue", CUE);
            return doc;
        }

        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("bomFormat", "CycloneDX");
        doc.put("specVersion", "1.5");
        doc.put("serialNumber", "urn:uuid:" + UUID.randomUUID());
        doc.put("version", 1);
        Map<String, Object> metadata = new LinkedHashMap<>();
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("type", "application");
        root.put("name", productRemoteId);
        root.put("version", version);
        metadata.put("component", root);
        doc.put("metadata", metadata);
        List<Map<String, Object>> comps = new ArrayList<>();
        for (Map<String, String> c : components) {
            Map<String, Object> comp = new LinkedHashMap<>();
            comp.put("type", "library");
            comp.put("name", c.get("name"));
            comp.put("version", c.get("version"));
            comp.put("purl", "pkg:maven/" + c.get("name") + "@" + c.get("version"));
            comps.add(comp);
        }
        doc.put("components", comps);
        doc.put("wave", 143);
        doc.put("cue", CUE);
        return doc;
    }

    private int componentCount(Map<String, Object> doc, String format) {
        if ("SPDX".equalsIgnoreCase(format)) {
            Object pkgs = doc.get("packages");
            return pkgs instanceof List<?> l ? l.size() : 0;
        }
        Object comps = doc.get("components");
        return comps instanceof List<?> l ? l.size() : 0;
    }

    private Map<String, Object> listView(CraPublicSbomEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("productRemoteId", e.getProductRemoteId());
        m.put("format", e.getFormat());
        m.put("version", e.getVersion());
        m.put("componentCount", e.getComponentCount());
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

    private java.util.Optional<CraPublicSbomEntity> resolvePublished(String remoteId, UUID tenantId) {
        if (tenantId != null) {
            return sbomRepository.findByTenantIdAndProductRemoteId(tenantId, remoteId)
                    .filter(CraPublicSbomEntity::isPublished)
                    .or(() -> sbomRepository.findByProductRemoteId(remoteId).filter(CraPublicSbomEntity::isPublished));
        }
        return sbomRepository.findByProductRemoteId(remoteId).filter(CraPublicSbomEntity::isPublished);
    }

    private List<CraPublicSbomEntity> publishedFor(UUID tenantId) {
        if (tenantId == null) return sbomRepository.findByPublishedTrueOrderByProductRemoteIdAsc();
        List<CraPublicSbomEntity> t = sbomRepository.findByTenantIdAndPublishedTrueOrderByProductRemoteIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return sbomRepository.findByPublishedTrueOrderByProductRemoteIdAsc();
    }

    private List<CraPublicSbomEntity> sbomsFor(UUID tenantId) {
        if (tenantId == null) return sbomRepository.findAllByOrderByProductRemoteIdAsc();
        List<CraPublicSbomEntity> t = sbomRepository.findByTenantIdOrderByProductRemoteIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return sbomRepository.findAllByOrderByProductRemoteIdAsc();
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
        List<CraPublicSbomSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CraPublicSbomSyncRunEntity r : runs) {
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
        CraPublicSbomSyncRunEntity r = new CraPublicSbomSyncRunEntity();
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
