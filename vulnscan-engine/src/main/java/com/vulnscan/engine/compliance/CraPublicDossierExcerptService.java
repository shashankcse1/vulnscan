package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraDossierEntity;
import com.vulnscan.core.entity.CraDossierSectionEntity;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CraPublicDossierExcerptEntity;
import com.vulnscan.core.entity.CraPublicDossierExcerptSyncRunEntity;
import com.vulnscan.core.repository.CraDossierRepository;
import com.vulnscan.core.repository.CraDossierSectionRepository;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CraPublicDossierExcerptRepository;
import com.vulnscan.core.repository.CraPublicDossierExcerptSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Wave 149 — CRA public Annex VII dossier section excerpts lite.
 * Redacted section cues for ACTIVE products via anonymous public API —
 * not full public Annex VII CMS / not notified-body portal.
 */
@Service
public class CraPublicDossierExcerptService {

    public static final String CUE =
            "CRA public dossier section excerpts lite — not full public Annex VII CMS / not notified-body portal";

    private static final List<String> PUBLIC_SECTION_CODES = List.of(
            "SUPPORT", "CONFORMITY", "VULN_HANDLING");

    private static final Map<String, String> SECTION_TITLES = Map.of(
            "SUPPORT", "Support period declaration",
            "CONFORMITY", "Conformity assessment cues",
            "VULN_HANDLING", "Vulnerability handling process");

    private static final Pattern UUID_PATTERN = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");

    private final CraPublicDossierExcerptRepository excerptRepository;
    private final CraPublicDossierExcerptSyncRunRepository syncRunRepository;
    private final CraProductRepository productRepository;
    private final CraDossierRepository dossierRepository;
    private final CraDossierSectionRepository sectionRepository;
    private final CraNis2EvidenceService evidenceService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public CraPublicDossierExcerptService(CraPublicDossierExcerptRepository excerptRepository,
                                          CraPublicDossierExcerptSyncRunRepository syncRunRepository,
                                          CraProductRepository productRepository,
                                          CraDossierRepository dossierRepository,
                                          CraDossierSectionRepository sectionRepository,
                                          @Autowired(required = false) CraNis2EvidenceService evidenceService,
                                          AuditService auditService) {
        this.excerptRepository = excerptRepository;
        this.syncRunRepository = syncRunRepository;
        this.productRepository = productRepository;
        this.dossierRepository = dossierRepository;
        this.sectionRepository = sectionRepository;
        this.evidenceService = evidenceService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPublishedProducts(UUID tenantId) {
        List<CraPublicDossierExcerptEntity> published = publishedFor(tenantId);
        Map<String, Map<String, Object>> byProduct = new LinkedHashMap<>();
        for (CraPublicDossierExcerptEntity e : published) {
            byProduct.computeIfAbsent(e.getProductRemoteId(), rid -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("productRemoteId", rid);
                m.put("excerptCount", 0);
                m.put("sectionCodes", new ArrayList<String>());
                m.put("lastPublishedAt", null);
                return m;
            });
            Map<String, Object> row = byProduct.get(e.getProductRemoteId());
            row.put("excerptCount", (Integer) row.get("excerptCount") + 1);
            @SuppressWarnings("unchecked")
            List<String> codes = (List<String>) row.get("sectionCodes");
            codes.add(e.getSectionCode());
            if (e.getPublishedAt() != null) {
                String prev = (String) row.get("lastPublishedAt");
                if (prev == null || e.getPublishedAt().isAfter(Instant.parse(prev))) {
                    row.put("lastPublishedAt", e.getPublishedAt().toString());
                }
            }
        }
        for (Map<String, Object> row : byProduct.values()) {
            CraProductEntity product = resolveProduct(String.valueOf(row.get("productRemoteId")), tenantId)
                    .orElse(null);
            if (product != null) {
                row.put("productName", product.getName());
                row.put("version", product.getVersion());
            }
        }
        List<Map<String, Object>> items = new ArrayList<>(byProduct.values());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 149);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getPublishedExcerpts(String productRemoteId, UUID tenantId) {
        String rid = productRemoteId == null ? "" : productRemoteId.trim();
        CraProductEntity product = requireActiveProduct(rid, tenantId);
        List<CraPublicDossierExcerptEntity> excerpts = resolvePublishedExcerpts(rid, tenantId)
                .filter(list -> !list.isEmpty())
                .orElseThrow(() -> new IllegalArgumentException("Published dossier excerpts not found"));

        List<Map<String, Object>> items = new ArrayList<>();
        for (CraPublicDossierExcerptEntity e : excerpts) {
            items.add(publicExcerptView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("productRemoteId", rid);
        out.put("productName", product.getName());
        out.put("version", product.getVersion());
        out.put("excerptCount", items.size());
        out.put("sections", items);
        out.put("wave", 149);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CraPublicDossierExcerptEntity> all = excerptsFor(tenantId);
        int published = 0, draft = 0;
        Set<String> products = new LinkedHashSet<>();
        Instant lastPublished = null;
        for (CraPublicDossierExcerptEntity e : all) {
            if (e.isPublished()) {
                published++;
                products.add(e.getProductRemoteId());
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
        out.put("productsWithExcerpts", products.size());
        out.put("lastPublishedAt", lastPublished == null ? null : lastPublished.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 149);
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
        List<String> seedProducts = List.of("vulnscan-server", "edge-gateway-fw");
        if (!dryRun) {
            for (String remoteId : seedProducts) {
                if (!isActiveProduct(remoteId, tenantId)) continue;
                upserted += upsertProductExcerpts(remoteId, tenantId, forceSeed);
            }
            recordSyncRun(tenantId, "SYNC", false, upserted, 0,
                    "forceSeed=" + forceSeed, actor);
            auditService.record("CRA_PUBLIC_DOSSIER_EXCERPT_SYNC", actor, "CraPublicDossierExcerpt",
                    "batch", "upserted=" + upserted + " forceSeed=" + forceSeed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("upserted", dryRun ? 0 : upserted);
        out.put("seedProducts", seedProducts);
        out.put("sectionCodes", PUBLIC_SECTION_CODES);
        out.put("wave", 149);
        out.put("cue", dryRun
                ? "Would seed CRA public dossier excerpts for ACTIVE products"
                : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> publish(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String productRemoteId = body == null || body.get("productRemoteId") == null
                ? null : String.valueOf(body.get("productRemoteId")).trim();

        int published = 0;
        List<String> publishedProducts = new ArrayList<>();
        if (!dryRun) {
            if (productRemoteId != null && !productRemoteId.isBlank()) {
                int n = publishProduct(productRemoteId, tenantId);
                if (n > 0) {
                    published = n;
                    publishedProducts.add(productRemoteId);
                }
            } else {
                Set<String> seen = new LinkedHashSet<>();
                for (CraPublicDossierExcerptEntity e : excerptsFor(tenantId)) {
                    if (e.isPublished() || !isActiveProduct(e.getProductRemoteId(), tenantId)) continue;
                    if (seen.add(e.getProductRemoteId())) {
                        int n = publishProduct(e.getProductRemoteId(), tenantId);
                        if (n > 0) {
                            published += n;
                            publishedProducts.add(e.getProductRemoteId());
                        }
                    }
                }
            }
            recordSyncRun(tenantId, "PUBLISH", false, 0, published,
                    "products=" + publishedProducts, actor);
            auditService.record("CRA_PUBLIC_DOSSIER_EXCERPT_PUBLISH", actor, "CraPublicDossierExcerpt",
                    productRemoteId == null ? "all" : productRemoteId,
                    "published=" + published + " dryRun=false", tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("published", dryRun ? 0 : published);
        out.put("productRemoteIds", dryRun ? List.of() : publishedProducts);
        out.put("wave", 149);
        out.put("cue", dryRun ? "Would publish CRA public dossier excerpts" : CUE);
        return out;
    }

    // --- helpers ---

    private int upsertProductExcerpts(String productRemoteId, UUID tenantId, boolean forceSeed) {
        int count = 0;
        CraProductEntity product = resolveProduct(productRemoteId, tenantId).orElse(null);
        CraDossierEntity dossier = resolveDossier(productRemoteId, product, tenantId).orElse(null);
        String dossierRemoteId = dossier == null ? null : dossier.getRemoteId();

        for (String code : PUBLIC_SECTION_CODES) {
            if (upsertOneExcerpt(productRemoteId, dossierRemoteId, code, product, dossier, tenantId, forceSeed)) {
                count++;
            }
        }
        return count;
    }

    private boolean upsertOneExcerpt(String productRemoteId, String dossierRemoteId, String code,
                                     CraProductEntity product, CraDossierEntity dossier,
                                     UUID tenantId, boolean forceSeed) {
        CraPublicDossierExcerptEntity e = excerptRepository
                .findByTenantIdAndProductRemoteIdAndSectionCode(tenantId, productRemoteId, code)
                .or(() -> excerptRepository.findByProductRemoteIdAndSectionCode(productRemoteId, code))
                .orElseGet(CraPublicDossierExcerptEntity::new);

        if (e.getId() != null && !forceSeed && "SEED".equals(e.getSource())) {
            return false;
        }

        Map<String, Object> built = buildExcerpt(code, product, dossier, tenantId);

        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
        }
        e.setTenantId(tenantId);
        e.setProductRemoteId(productRemoteId);
        e.setDossierRemoteId(dossierRemoteId);
        e.setSectionCode(code);
        e.setTitle(String.valueOf(built.get("title")));
        e.setStatus(String.valueOf(built.get("status")));
        e.setExcerptJson(toJson(built.get("excerpt")));
        e.setSource(dossier == null ? "SEED" : "DOSSIER");
        if (e.isPublished()) {
            // keep published state on re-sync
        }
        excerptRepository.save(e);
        return true;
    }

    private Map<String, Object> buildExcerpt(String code, CraProductEntity product,
                                             CraDossierEntity dossier, UUID tenantId) {
        CraDossierSectionEntity section = null;
        if (dossier != null) {
            for (CraDossierSectionEntity s : sectionRepository.findByDossierIdOrderByCodeAsc(dossier.getId())) {
                if (code.equals(s.getCode())) {
                    section = s;
                    break;
                }
            }
        }

        String title = SECTION_TITLES.getOrDefault(code, code);
        String status;
        Map<String, Object> excerpt;

        if (section != null) {
            title = section.getTitle() == null ? title : section.getTitle();
            status = section.getStatus() == null ? "PARTIAL" : section.getStatus();
            excerpt = redactExcerpt(section, product);
        } else {
            excerpt = labExcerpt(code, product);
            status = String.valueOf(excerpt.remove("_status"));
            excerpt.remove("_status");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("title", title);
        out.put("status", status);
        out.put("excerpt", excerpt);
        return out;
    }

    private Map<String, Object> redactExcerpt(CraDossierSectionEntity section, CraProductEntity product) {
        Map<String, Object> excerpt = new LinkedHashMap<>();
        excerpt.put("sectionCode", section.getCode());
        if (section.getEvidenceCue() != null) {
            excerpt.put("evidenceCue", redactString(section.getEvidenceCue()));
        }
        if (section.getDetailJson() != null && !section.getDetailJson().isBlank()) {
            try {
                @SuppressWarnings("unchecked")
                Map<String, Object> detail = mapper.readValue(section.getDetailJson(), Map.class);
                excerpt.put("cues", redactMap(detail));
            } catch (JsonProcessingException ignored) {
                excerpt.put("summary", redactString(section.getEvidenceCue()));
            }
        }
        if (product != null) {
            excerpt.put("productName", product.getName());
            excerpt.put("productVersion", product.getVersion());
        }
        excerpt.put("redacted", true);
        excerpt.put("wave", 149);
        return excerpt;
    }

    private Map<String, Object> labExcerpt(String code, CraProductEntity product) {
        String name = product == null ? "lab-product" : product.getName();
        Map<String, Object> excerpt = new LinkedHashMap<>();
        excerpt.put("sectionCode", code);
        excerpt.put("redacted", true);
        excerpt.put("wave", 149);
        switch (code) {
            case "SUPPORT" -> {
                excerpt.put("evidenceCue", "Support period declaration — manufacturer commitment to security updates");
                excerpt.put("cues", Map.of(
                        "supportPeriodDeclared", product != null && product.getSupportPeriodEnd() != null,
                        "manufacturer", product == null ? "VulnScan Lab" : nullToEmpty(product.getManufacturer()),
                        "transparencyPage", "/api/v1/public/cra/support-periods"));
                excerpt.put("_status", product != null && product.getSupportPeriodEnd() != null ? "PRESENT" : "PARTIAL");
            }
            case "CONFORMITY" -> {
                excerpt.put("evidenceCue", "Conformity assessment cues — CE marking and product classification");
                excerpt.put("cues", Map.of(
                        "ceMarking", product != null && product.isCeMarking(),
                        "productType", product == null ? "software" : nullToEmpty(product.getProductType()),
                        "framework", "EU CRA Annex VII"));
                excerpt.put("_status", product != null && product.isCeMarking() ? "PRESENT" : "PARTIAL");
            }
            case "VULN_HANDLING" -> {
                excerpt.put("evidenceCue", "Vulnerability handling process — coordinated disclosure policy");
                excerpt.put("cues", Map.of(
                        "acknowledgeSla", "24h",
                        "criticalFixSla", "72h",
                        "reporterChannel", "/api/v1/public/cra/report",
                        "disclosurePolicy", "/api/v1/public/cra/disclosure-policy"));
                excerpt.put("_status", "PRESENT");
            }
            default -> {
                excerpt.put("evidenceCue", "Annex VII section cue for " + name);
                excerpt.put("_status", "PARTIAL");
            }
        }
        return excerpt;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> redactMap(Map<String, Object> in) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : in.entrySet()) {
            String key = e.getKey();
            if (isInternalKey(key)) continue;
            Object val = e.getValue();
            if (val instanceof String s) {
                if (looksLikeUuid(s)) continue;
                out.put(key, redactString(s));
            } else if (val instanceof List<?> list) {
                List<Object> cleaned = new ArrayList<>();
                for (Object item : list) {
                    if (item instanceof String s && looksLikeUuid(s)) continue;
                    if (item instanceof Map<?, ?> m) {
                        cleaned.add(redactMap((Map<String, Object>) m));
                    } else if (!(item instanceof String) || !looksLikeUuid(String.valueOf(item))) {
                        cleaned.add(item);
                    }
                }
                if (!cleaned.isEmpty()) out.put(key, cleaned);
            } else if (val instanceof Map<?, ?> m) {
                out.put(key, redactMap((Map<String, Object>) m));
            } else if (val != null && !looksLikeUuid(String.valueOf(val))) {
                out.put(key, val);
            }
        }
        return out;
    }

    private boolean isInternalKey(String key) {
        if (key == null) return true;
        String k = key.toLowerCase(Locale.ROOT);
        return k.endsWith("id") || k.endsWith("ids") || k.contains("uuid")
                || "applicationid".equals(k) || "dossierid".equals(k) || "productid".equals(k)
                || "sbomids".equals(k) || "tenantid".equals(k);
    }

    private boolean looksLikeUuid(String s) {
        return s != null && UUID_PATTERN.matcher(s.trim()).matches();
    }

    private String redactString(String s) {
        if (s == null) return null;
        return UUID_PATTERN.matcher(s).replaceAll("[redacted]");
    }

    private int publishProduct(String productRemoteId, UUID tenantId) {
        requireActiveProduct(productRemoteId, tenantId);
        int count = 0;
        for (CraPublicDossierExcerptEntity e : excerptRepository
                .findByTenantIdAndProductRemoteIdOrderBySectionCodeAsc(tenantId, productRemoteId)) {
            if (publishEntity(e)) count++;
        }
        if (count == 0) {
            for (CraPublicDossierExcerptEntity e : excerptRepository
                    .findByProductRemoteIdOrderBySectionCodeAsc(productRemoteId)) {
                if (publishEntity(e)) count++;
            }
        }
        if (count == 0) {
            throw new IllegalArgumentException("Dossier excerpts not found — sync first");
        }
        return count;
    }

    private boolean publishEntity(CraPublicDossierExcerptEntity e) {
        if (e.isPublished()) return false;
        e.setPublished(true);
        e.setPublishedAt(Instant.now());
        excerptRepository.save(e);
        return true;
    }

    private Map<String, Object> publicExcerptView(CraPublicDossierExcerptEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sectionCode", e.getSectionCode());
        m.put("title", e.getTitle());
        m.put("status", e.getStatus());
        m.put("excerpt", parseExcerpt(e.getExcerptJson()));
        m.put("publishedAt", e.getPublishedAt() == null ? null : e.getPublishedAt().toString());
        return m;
    }

    private Object parseExcerpt(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return mapper.readValue(json, Object.class);
        } catch (JsonProcessingException e) {
            return Map.of("summary", redactString(json));
        }
    }

    private java.util.Optional<CraDossierEntity> resolveDossier(String productRemoteId,
                                                                   CraProductEntity product,
                                                                   UUID tenantId) {
        if (tenantId != null && product != null) {
            java.util.Optional<CraDossierEntity> byProduct = dossierRepository
                    .findByTenantIdAndProductId(tenantId, product.getId());
            if (byProduct.isPresent()) return byProduct;
        }
        if (tenantId != null) {
            java.util.Optional<CraDossierEntity> byRemote = dossierRepository
                    .findByTenantIdAndRemoteId(tenantId, productRemoteId);
            if (byRemote.isPresent()) return byRemote;
        }
        return java.util.Optional.empty();
    }

    private java.util.Optional<CraProductEntity> resolveProduct(String remoteId, UUID tenantId) {
        if (tenantId != null) {
            return productRepository.findByTenantIdAndRemoteId(tenantId, remoteId)
                    .or(() -> productRepository.findByRemoteId(remoteId));
        }
        return productRepository.findByRemoteId(remoteId);
    }

    private java.util.Optional<List<CraPublicDossierExcerptEntity>> resolvePublishedExcerpts(
            String remoteId, UUID tenantId) {
        if (tenantId != null) {
            List<CraPublicDossierExcerptEntity> t = excerptRepository
                    .findByTenantIdAndProductRemoteIdAndPublishedTrueOrderBySectionCodeAsc(tenantId, remoteId);
            if (!t.isEmpty()) return java.util.Optional.of(t);
        }
        List<CraPublicDossierExcerptEntity> all = excerptRepository
                .findByProductRemoteIdAndPublishedTrueOrderBySectionCodeAsc(remoteId);
        return all.isEmpty() ? java.util.Optional.empty() : java.util.Optional.of(all);
    }

    private List<CraPublicDossierExcerptEntity> publishedFor(UUID tenantId) {
        if (tenantId == null) {
            return excerptRepository.findByPublishedTrueOrderByProductRemoteIdAscSectionCodeAsc();
        }
        List<CraPublicDossierExcerptEntity> t = excerptRepository
                .findByTenantIdAndPublishedTrueOrderByProductRemoteIdAscSectionCodeAsc(tenantId);
        if (!t.isEmpty()) return t;
        return excerptRepository.findByPublishedTrueOrderByProductRemoteIdAscSectionCodeAsc();
    }

    private List<CraPublicDossierExcerptEntity> excerptsFor(UUID tenantId) {
        if (tenantId == null) {
            return excerptRepository.findAllByOrderByProductRemoteIdAscSectionCodeAsc();
        }
        List<CraPublicDossierExcerptEntity> t = excerptRepository
                .findByTenantIdOrderByProductRemoteIdAscSectionCodeAsc(tenantId);
        if (!t.isEmpty()) return t;
        return excerptRepository.findAllByOrderByProductRemoteIdAscSectionCodeAsc();
    }

    private boolean isActiveProduct(String remoteId, UUID tenantId) {
        return resolveProduct(remoteId, tenantId)
                .map(p -> "ACTIVE".equalsIgnoreCase(p.getStatus()))
                .orElse(false);
    }

    private CraProductEntity requireActiveProduct(String remoteId, UUID tenantId) {
        CraProductEntity p = resolveProduct(remoteId, tenantId)
                .orElseThrow(() -> new IllegalArgumentException("Product not found"));
        if (!"ACTIVE".equalsIgnoreCase(p.getStatus())) {
            throw new IllegalArgumentException("Product not found");
        }
        return p;
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CraPublicDossierExcerptSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CraPublicDossierExcerptSyncRunEntity r : runs) {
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
        CraPublicDossierExcerptSyncRunEntity r = new CraPublicDossierExcerptSyncRunEntity();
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

    private String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private String toJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("json encode failed", e);
        }
    }
}
