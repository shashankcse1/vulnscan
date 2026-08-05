package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CraPublicDocEntity;
import com.vulnscan.core.entity.CraPublicDossierExcerptEntity;
import com.vulnscan.core.entity.CraPublicSbomEntity;
import com.vulnscan.core.entity.CraPublicTransparencyIndexEntity;
import com.vulnscan.core.entity.CraPublicTransparencyIndexSyncRunEntity;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CraPublicDocRepository;
import com.vulnscan.core.repository.CraPublicDossierExcerptRepository;
import com.vulnscan.core.repository.CraPublicSbomRepository;
import com.vulnscan.core.repository.CraPublicTransparencyIndexRepository;
import com.vulnscan.core.repository.CraPublicTransparencyIndexSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 156 — CRA public DoC + SBOM combined transparency index lite.
 * Anonymous index of ACTIVE products with published SBOM + DoC + dossier excerpt counts —
 * not notified-body portal / not ENISA registry SaaS / not full corporate CMS.
 */
@Service
public class CraPublicTransparencyIndexService {

    public static final String CUE =
            "CRA public transparency index lite — not notified-body portal / not ENISA registry SaaS / not full corporate CMS";

    private final CraPublicTransparencyIndexRepository indexRepository;
    private final CraPublicTransparencyIndexSyncRunRepository syncRunRepository;
    private final CraProductRepository productRepository;
    private final CraPublicSbomRepository sbomRepository;
    private final CraPublicDocRepository docRepository;
    private final CraPublicDossierExcerptRepository excerptRepository;
    private final AuditService auditService;
    private final ObjectProvider<CraPublicSbomService> sbomServiceProvider;
    private final ObjectProvider<CraPublicDocService> docServiceProvider;
    private final ObjectProvider<CraPublicDossierExcerptService> excerptServiceProvider;
    private final ObjectProvider<CraTransparencyService> transparencyServiceProvider;
    private final ObjectProvider<CraRiskClassCatalogService> riskClassServiceProvider;

    public CraPublicTransparencyIndexService(CraPublicTransparencyIndexRepository indexRepository,
                                               CraPublicTransparencyIndexSyncRunRepository syncRunRepository,
                                               CraProductRepository productRepository,
                                               CraPublicSbomRepository sbomRepository,
                                               CraPublicDocRepository docRepository,
                                               CraPublicDossierExcerptRepository excerptRepository,
                                               AuditService auditService,
                                               ObjectProvider<CraPublicSbomService> sbomServiceProvider,
                                               ObjectProvider<CraPublicDocService> docServiceProvider,
                                               ObjectProvider<CraPublicDossierExcerptService> excerptServiceProvider,
                                               ObjectProvider<CraTransparencyService> transparencyServiceProvider,
                                               ObjectProvider<CraRiskClassCatalogService> riskClassServiceProvider) {
        this.indexRepository = indexRepository;
        this.syncRunRepository = syncRunRepository;
        this.productRepository = productRepository;
        this.sbomRepository = sbomRepository;
        this.docRepository = docRepository;
        this.excerptRepository = excerptRepository;
        this.auditService = auditService;
        this.sbomServiceProvider = sbomServiceProvider;
        this.docServiceProvider = docServiceProvider;
        this.excerptServiceProvider = excerptServiceProvider;
        this.transparencyServiceProvider = transparencyServiceProvider;
        this.riskClassServiceProvider = riskClassServiceProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPublicIndex(UUID tenantId) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> row : buildIndexRows(tenantId)) {
            items.add(publicView(tenantId, row));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 156);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<Map<String, Object>> rows = buildIndexRows(tenantId);
        int sbomPublished = 0, docPublished = 0, fullTransparency = 0, excerpts = 0;
        for (Map<String, Object> r : rows) {
            if (Boolean.TRUE.equals(r.get("sbomPublished"))) sbomPublished++;
            if (Boolean.TRUE.equals(r.get("docPublished"))) docPublished++;
            if (Boolean.TRUE.equals(r.get("sbomPublished")) && Boolean.TRUE.equals(r.get("docPublished"))) {
                fullTransparency++;
            }
            excerpts += intVal(r.get("dossierExcerptCount"));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("activeProducts", rows.size());
        out.put("sbomPublished", sbomPublished);
        out.put("docPublished", docPublished);
        out.put("fullTransparency", fullTransparency);
        out.put("totalDossierExcerpts", excerpts);
        out.put("indexedRows", indexRowsFor(tenantId).size());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 156);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        Map<String, Object> sum = summary(tenantId);
        int active = intVal(sum.get("activeProducts"));
        int full = intVal(sum.get("fullTransparency"));
        double score = active == 0 ? 0.0 : round(100.0 * full / active);
        List<String> gaps = new ArrayList<>();
        if (intVal(sum.get("sbomPublished")) < active) {
            gaps.add("Some ACTIVE products missing published SBOM — sync/publish Wave 143");
        }
        if (intVal(sum.get("docPublished")) < active) {
            gaps.add("Some ACTIVE products missing published DoC — sync/publish Wave 151");
        }
        if (intVal(sum.get("totalDossierExcerpts")) == 0) {
            gaps.add("No published dossier excerpts — sync Wave 149");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("activeProducts", active);
        out.put("fullTransparency", full);
        out.put("sbomPublished", sum.get("sbomPublished"));
        out.put("docPublished", sum.get("docPublished"));
        out.put("gaps", gaps);
        out.put("gapCount", gaps.size());
        out.put("wave", 156);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        int sbomsEnsured = 0, docsEnsured = 0, excerptsEnsured = 0;
        if (forceSeed && !dryRun) {
            CraTransparencyService transparency = transparencyServiceProvider.getIfAvailable();
            if (transparency != null) {
                transparency.sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            }
            CraPublicSbomService sbomSvc = sbomServiceProvider.getIfAvailable();
            if (sbomSvc != null) {
                Map<String, Object> r = sbomSvc.sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
                sbomSvc.publish(Map.of("dryRun", false), tenantId, actor);
                sbomsEnsured = intVal(r.get("upserted"));
            }
            CraPublicDocService docSvc = docServiceProvider.getIfAvailable();
            if (docSvc != null) {
                Map<String, Object> r = docSvc.sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
                docSvc.publish(Map.of("dryRun", false), tenantId, actor);
                docsEnsured = intVal(r.get("upserted"));
            }
            CraPublicDossierExcerptService excerptSvc = excerptServiceProvider.getIfAvailable();
            if (excerptSvc != null) {
                Map<String, Object> r = excerptSvc.sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
                excerptSvc.publish(Map.of("dryRun", false), tenantId, actor);
                excerptsEnsured = intVal(r.get("upserted"));
            }
        }

        List<Map<String, Object>> rows = buildIndexRows(tenantId);
        int indexed = 0, pubSboms = 0, pubDocs = 0;
        if (!dryRun) {
            Instant now = Instant.now();
            for (Map<String, Object> row : rows) {
                persistIndexRow(tenantId, row, now, forceSeed ? "SEED" : "SYNC");
                indexed++;
                if (Boolean.TRUE.equals(row.get("sbomPublished"))) pubSboms++;
                if (Boolean.TRUE.equals(row.get("docPublished"))) pubDocs++;
            }
            recordRun(tenantId, forceSeed ? "index-forceSeed" : "index-sync", false,
                    indexed, pubSboms, pubDocs,
                    "sboms=" + sbomsEnsured + " docs=" + docsEnsured + " excerpts=" + excerptsEnsured, actor);
            auditService.record("CRA_PUBLIC_INDEX_SYNC", actor, "CraPublicTransparencyIndex", null,
                    "indexed=" + indexed + " forceSeed=" + forceSeed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("indexed", dryRun ? 0 : indexed);
        out.put("publishedSboms", dryRun ? 0 : pubSboms);
        out.put("publishedDocs", dryRun ? 0 : pubDocs);
        out.put("sbomsEnsured", sbomsEnsured);
        out.put("docsEnsured", docsEnsured);
        out.put("excerptsEnsured", excerptsEnsured);
        out.put("items", dryRun ? rows.stream().map(r -> publicView(tenantId, r)).toList() : List.of());
        out.put("wave", 156);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to persist transparency index" : CUE);
        return out;
    }

    // --- internals ---

    private List<Map<String, Object>> buildIndexRows(UUID tenantId) {
        Set<String> sbomPublished = publishedSbomIds(tenantId);
        Set<String> docPublished = publishedDocIds(tenantId);
        Map<String, Integer> excerptCounts = excerptCountsByProduct(tenantId);

        List<Map<String, Object>> rows = new ArrayList<>();
        for (CraProductEntity p : activeProducts(tenantId)) {
            String rid = p.getRemoteId();
            boolean sbom = sbomPublished.contains(rid);
            boolean doc = docPublished.contains(rid);
            int excerptCount = excerptCounts.getOrDefault(rid, 0);
            int score = transparencyScore(sbom, doc, excerptCount);

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("productRemoteId", rid);
            row.put("productName", p.getName());
            row.put("productVersion", p.getVersion());
            row.put("productStatus", p.getStatus());
            row.put("sbomPublished", sbom);
            row.put("docPublished", doc);
            row.put("dossierExcerptCount", excerptCount);
            row.put("transparencyScore", score);
            rows.add(row);
        }
        return rows;
    }

    private void persistIndexRow(UUID tenantId, Map<String, Object> row, Instant now, String source) {
        String rid = String.valueOf(row.get("productRemoteId"));
        CraPublicTransparencyIndexEntity e = indexRepository
                .findByTenantIdAndProductRemoteId(tenantId, rid)
                .orElseGet(CraPublicTransparencyIndexEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(now);
        }
        e.setTenantId(tenantId);
        e.setProductRemoteId(rid);
        e.setProductName(String.valueOf(row.get("productName")));
        e.setProductVersion(row.get("productVersion") == null ? null : String.valueOf(row.get("productVersion")));
        e.setProductStatus(String.valueOf(row.get("productStatus")));
        e.setSbomPublished(Boolean.TRUE.equals(row.get("sbomPublished")));
        e.setDocPublished(Boolean.TRUE.equals(row.get("docPublished")));
        e.setDossierExcerptCount(intVal(row.get("dossierExcerptCount")));
        e.setTransparencyScore(intVal(row.get("transparencyScore")));
        e.setSource(source);
        e.setIndexedAt(now);
        e.setUpdatedAt(now);
        indexRepository.save(e);
    }

    private static int transparencyScore(boolean sbom, boolean doc, int excerptCount) {
        int score = 0;
        if (sbom) score += 40;
        if (doc) score += 40;
        if (excerptCount > 0) score += Math.min(20, excerptCount * 5);
        return score;
    }

    private Map<String, Object> publicView(UUID tenantId, Map<String, Object> row) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", row.get("productRemoteId"));
        m.put("name", row.get("productName"));
        m.put("version", row.get("productVersion"));
        m.put("status", row.get("productStatus"));
        m.put("sbomPublished", row.get("sbomPublished"));
        m.put("docPublished", row.get("docPublished"));
        m.put("dossierExcerptCount", row.get("dossierExcerptCount"));
        m.put("transparencyScore", row.get("transparencyScore"));
        CraRiskClassCatalogService riskSvc = riskClassServiceProvider.getIfAvailable();
        if (riskSvc != null && row.get("productRemoteId") != null) {
            Map<String, Object> cue = riskSvc.lookupCue(tenantId, String.valueOf(row.get("productRemoteId")));
            if (cue.get("riskClass") != null) m.put("riskClass", cue.get("riskClass"));
            if (cue.get("ceMarking") != null) m.put("ceMarking", cue.get("ceMarking"));
        }
        return m;
    }

    private Set<String> publishedSbomIds(UUID tenantId) {
        Set<String> out = new HashSet<>();
        List<CraPublicSbomEntity> list = tenantId == null
                ? sbomRepository.findByPublishedTrueOrderByProductRemoteIdAsc()
                : sbomRepository.findByTenantIdAndPublishedTrueOrderByProductRemoteIdAsc(tenantId);
        for (CraPublicSbomEntity e : list) {
            out.add(e.getProductRemoteId());
        }
        return out;
    }

    private Set<String> publishedDocIds(UUID tenantId) {
        Set<String> out = new HashSet<>();
        List<CraPublicDocEntity> list = tenantId == null
                ? docRepository.findByPublishedTrueOrderByProductRemoteIdAsc()
                : docRepository.findByTenantIdAndPublishedTrueOrderByProductRemoteIdAsc(tenantId);
        for (CraPublicDocEntity e : list) {
            out.add(e.getProductRemoteId());
        }
        return out;
    }

    private Map<String, Integer> excerptCountsByProduct(UUID tenantId) {
        Map<String, Integer> counts = new HashMap<>();
        List<CraPublicDossierExcerptEntity> list = tenantId == null
                ? excerptRepository.findByPublishedTrueOrderByProductRemoteIdAscSectionCodeAsc()
                : excerptRepository.findByTenantIdAndPublishedTrueOrderByProductRemoteIdAscSectionCodeAsc(tenantId);
        for (CraPublicDossierExcerptEntity e : list) {
            counts.merge(e.getProductRemoteId(), 1, Integer::sum);
        }
        return counts;
    }

    private List<CraProductEntity> activeProducts(UUID tenantId) {
        List<CraProductEntity> all = tenantId == null
                ? productRepository.findAllByOrderByNameAsc()
                : productRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (all.isEmpty() && tenantId != null) {
            all = productRepository.findAllByOrderByNameAsc();
        }
        return all.stream().filter(p -> "ACTIVE".equalsIgnoreCase(p.getStatus())).toList();
    }

    private List<CraPublicTransparencyIndexEntity> indexRowsFor(UUID tenantId) {
        return tenantId == null
                ? indexRepository.findAllByOrderByProductNameAsc()
                : indexRepository.findByTenantIdOrderByProductNameAsc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int indexed,
                           int pubSboms, int pubDocs, String detail, String actor) {
        CraPublicTransparencyIndexSyncRunEntity run = new CraPublicTransparencyIndexSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setIndexed(indexed);
        run.setPublishedSboms(pubSboms);
        run.setPublishedDocs(pubDocs);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CraPublicTransparencyIndexSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CraPublicTransparencyIndexSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("indexed", r.getIndexed());
            m.put("publishedSboms", r.getPublishedSboms());
            m.put("publishedDocs", r.getPublishedDocs());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private static double round(double v) {
        return Math.round(v * 10.0) / 10.0;
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0;
        }
    }
}
