package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CraPublicDocEntity;
import com.vulnscan.core.entity.CraPublicDossierExcerptEntity;
import com.vulnscan.core.entity.CraPublicPortalConfigEntity;
import com.vulnscan.core.entity.CraPublicPortalSyncRunEntity;
import com.vulnscan.core.entity.CraPublicRiskClassEntity;
import com.vulnscan.core.entity.CraPublicSbomEntity;
import com.vulnscan.core.entity.CraTransparencyConfigEntity;
import com.vulnscan.core.entity.CsafPublicAdvisoryEntity;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CraPublicDocRepository;
import com.vulnscan.core.repository.CraPublicDossierExcerptRepository;
import com.vulnscan.core.repository.CraPublicPortalConfigRepository;
import com.vulnscan.core.repository.CraPublicPortalSyncRunRepository;
import com.vulnscan.core.repository.CraPublicRiskClassRepository;
import com.vulnscan.core.repository.CraPublicSbomRepository;
import com.vulnscan.core.repository.CraTransparencyConfigRepository;
import com.vulnscan.core.repository.CsafPublicAdvisoryRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 172 — CRA public manufacturer portal meta pack lite.
 * Composed org cues + published-artifact counts + link map for anonymous portal landing —
 * not CMS / not notified-body portal.
 */
@Service
public class CraPublicPortalMetaService {

    public static final String CUE =
            "CRA public manufacturer portal meta pack lite — not CMS / not notified-body portal";

    private static final int SUMMARY_JSON_MAX = 8192;

    private final CraPublicPortalConfigRepository configRepository;
    private final CraPublicPortalSyncRunRepository syncRunRepository;
    private final CraTransparencyConfigRepository transparencyConfigRepository;
    private final CraProductRepository productRepository;
    private final CraPublicSbomRepository sbomRepository;
    private final CraPublicDocRepository docRepository;
    private final CraPublicRiskClassRepository riskClassRepository;
    private final CsafPublicAdvisoryRepository advisoryRepository;
    private final CraPublicDossierExcerptRepository excerptRepository;
    private final AuditService auditService;
    private final ObjectProvider<CraTransparencyService> transparencyServiceProvider;
    private final ObjectProvider<CraPublicTransparencyIndexService> indexServiceProvider;
    private final ObjectProvider<CraPublicPortalTrendCueService> trendCueServiceProvider;
    private final ObjectProvider<CraPublicSbomFreshnessGateService> sbomFreshnessProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public CraPublicPortalMetaService(CraPublicPortalConfigRepository configRepository,
                                        CraPublicPortalSyncRunRepository syncRunRepository,
                                        CraTransparencyConfigRepository transparencyConfigRepository,
                                        CraProductRepository productRepository,
                                        CraPublicSbomRepository sbomRepository,
                                        CraPublicDocRepository docRepository,
                                        CraPublicRiskClassRepository riskClassRepository,
                                        CsafPublicAdvisoryRepository advisoryRepository,
                                        CraPublicDossierExcerptRepository excerptRepository,
                                        AuditService auditService,
                                        ObjectProvider<CraTransparencyService> transparencyServiceProvider,
                                        ObjectProvider<CraPublicTransparencyIndexService> indexServiceProvider,
                                        ObjectProvider<CraPublicPortalTrendCueService> trendCueServiceProvider,
                                        ObjectProvider<CraPublicSbomFreshnessGateService> sbomFreshnessProvider) {
        this.configRepository = configRepository;
        this.syncRunRepository = syncRunRepository;
        this.transparencyConfigRepository = transparencyConfigRepository;
        this.productRepository = productRepository;
        this.sbomRepository = sbomRepository;
        this.docRepository = docRepository;
        this.riskClassRepository = riskClassRepository;
        this.advisoryRepository = advisoryRepository;
        this.excerptRepository = excerptRepository;
        this.auditService = auditService;
        this.transparencyServiceProvider = transparencyServiceProvider;
        this.indexServiceProvider = indexServiceProvider;
        this.trendCueServiceProvider = trendCueServiceProvider;
        this.sbomFreshnessProvider = sbomFreshnessProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> publicPortal(UUID tenantId) {
        return publicPortal(tenantId, "en");
    }

    @Transactional(readOnly = true)
    public Map<String, Object> publicPortal(UUID tenantId, String lang) {
        requirePublicEnabled(tenantId);
        CraPublicPortalConfigEntity config = configFor(tenantId);
        Map<String, Object> counts = buildCounts(tenantId);
        String normalized = EuCounselPackService.normalizeLang(lang);

        Map<String, Object> org = new LinkedHashMap<>();
        org.put("name", config.getOrgName());
        org.put("disclosureEmail", config.getDisclosureEmail());
        org.put("disclosureUrl", config.getDisclosureUrl());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("org", org);
        out.put("publicEnabled", config.isPublicEnabled());
        out.put("counts", counts);
        out.put("lang", normalized);
        out.put("availableLanguages", List.of("en", "de", "fr", "nl"));
        out.put("tagline", localizedTagline(normalized));
        mergeTrendCue(out, tenantId);
        mergeSbomFreshnessCue(out, tenantId);
        out.put("links", publicLinkMap());
        out.put("wave", 287);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, String> localizedTagline(String lang) {
        Map<String, String> out = new LinkedHashMap<>();
        out.put("en", "Security transparency portal — manufacturer-published artifacts");
        out.put("de", "Sicherheits-Transparenzportal — vom Hersteller veröffentlichte Artefakte");
        out.put("fr", "Portail de transparence sécurité — artefacts publiés par le fabricant");
        out.put("nl", "Beveiligingstransparantieportaal — door fabrikant gepubliceerde artefacten");
        String tagline = out.getOrDefault(lang, out.get("en"));
        Map<String, String> result = new LinkedHashMap<>();
        result.put("text", tagline);
        result.put("lang", lang);
        return result;
    }

    /** Wave 178 — merge public-safe readiness trend cue fields (no UUIDs) into the portal payload. */
    private void mergeTrendCue(Map<String, Object> out, UUID tenantId) {
        CraPublicPortalTrendCueService trendCue = trendCueServiceProvider.getIfAvailable();
        if (trendCue == null) return;
        try {
            Map<String, Object> tc = trendCue.publicCue(tenantId);
            out.put("trendDirection", tc.get("trendDirection"));
            out.put("scoreDelta", tc.get("scoreDelta"));
            out.put("sparklinePoints", tc.get("sparklinePoints"));
        } catch (Exception ignored) {
            // trend cue is best-effort — never fail the public portal payload
        }
    }

    /** Wave 312 — merge public-safe SBOM freshness cue (no tenant UUIDs). */
    private void mergeSbomFreshnessCue(Map<String, Object> out, UUID tenantId) {
        CraPublicSbomFreshnessGateService freshness = sbomFreshnessProvider.getIfAvailable();
        if (freshness == null) return;
        try {
            Map<String, Object> cue = freshness.publicCue(tenantId);
            out.put("sbomFreshness", cue.get("sbomFreshness"));
            out.put("sbomAgeHours", cue.get("ageHours"));
            out.put("sbomRecommendRescan", cue.get("recommendRescan"));
            out.put("sbomFreshnessWave", cue.get("wave"));
        } catch (Exception ignored) {
            // best-effort
        }
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        CraPublicPortalConfigEntity config = configFor(tenantId);
        Map<String, Object> counts = buildCounts(tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("orgName", config.getOrgName());
        out.put("publicEnabled", config.isPublicEnabled());
        out.put("source", config.getSource());
        out.put("updatedAt", config.getUpdatedAt() == null ? null : config.getUpdatedAt().toString());
        out.put("counts", counts);
        out.put("links", publicLinkMap());
        out.put("configRows", configRowsFor(tenantId).size());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 172);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        if (forceSeed && !dryRun) {
            CraTransparencyService transparency = transparencyServiceProvider.getIfAvailable();
            if (transparency != null) {
                transparency.sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            }
            CraPublicTransparencyIndexService indexSvc = indexServiceProvider.getIfAvailable();
            if (indexSvc != null) {
                indexSvc.sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            }
        }

        Map<String, Object> counts = buildCounts(tenantId);
        Map<String, Object> seedPreview = seedConfigPreview(tenantId);

        CraPublicPortalConfigEntity saved = null;
        if (!dryRun) {
            saved = upsertConfig(tenantId, seedPreview, counts, forceSeed ? "SEED" : "SYNC");
            recordRun(tenantId, forceSeed ? "portal-forceSeed" : "portal-sync", false, counts, actor);
            auditService.record("CRA_PUBLIC_PORTAL_SYNC", actor, "CraPublicPortalConfig",
                    saved.getId().toString(),
                    "products=" + counts.get("products") + " forceSeed=" + forceSeed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("config", dryRun ? seedPreview : configView(saved));
        out.put("counts", counts);
        out.put("links", publicLinkMap());
        out.put("wave", 172);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to persist portal meta" : CUE);
        return out;
    }

    // --- internals ---

    private void requirePublicEnabled(UUID tenantId) {
        CraPublicPortalConfigEntity config = configFor(tenantId);
        if (!config.isPublicEnabled()) {
            throw new IllegalStateException("CRA public portal is disabled");
        }
    }

    private CraPublicPortalConfigEntity configFor(UUID tenantId) {
        if (tenantId != null) {
            return configRepository.findByTenantId(tenantId)
                    .or(() -> configRepository.findAllByOrderByUpdatedAtDesc().stream().findFirst())
                    .orElseGet(() -> defaultConfigEntity(tenantId));
        }
        List<CraPublicPortalConfigEntity> all = configRepository.findAllByOrderByUpdatedAtDesc();
        if (!all.isEmpty()) return all.get(0);
        return defaultConfigEntity(null);
    }

    private CraPublicPortalConfigEntity defaultConfigEntity(UUID tenantId) {
        CraTransparencyConfigEntity tc = transparencyConfigFor(tenantId);
        CraPublicPortalConfigEntity c = new CraPublicPortalConfigEntity();
        c.setId(UUID.randomUUID());
        c.setTenantId(tenantId);
        c.setOrgName(tc.getOrgName());
        c.setDisclosureEmail(tc.getDisclosureEmail());
        c.setDisclosureUrl(tc.getDisclosureUrl());
        c.setPublicEnabled(tc.isPublicEnabled());
        c.setSource("DEFAULT");
        c.setCreatedAt(Instant.now());
        return c;
    }

    private CraTransparencyConfigEntity transparencyConfigFor(UUID tenantId) {
        if (tenantId != null) {
            return transparencyConfigRepository.findByTenantId(tenantId)
                    .or(() -> transparencyConfigRepository.findAllByOrderByUpdatedAtDesc().stream().findFirst())
                    .orElseGet(this::defaultTransparencyConfig);
        }
        List<CraTransparencyConfigEntity> all = transparencyConfigRepository.findAllByOrderByUpdatedAtDesc();
        if (!all.isEmpty()) return all.get(0);
        return defaultTransparencyConfig();
    }

    private CraTransparencyConfigEntity defaultTransparencyConfig() {
        CraTransparencyConfigEntity c = new CraTransparencyConfigEntity();
        c.setOrgName("VulnScan GmbH");
        c.setDisclosureEmail("security@vulnscan.local");
        c.setDisclosureUrl("/api/v1/public/cra/disclosure-policy");
        c.setPublicEnabled(true);
        return c;
    }

    private Map<String, Object> seedConfigPreview(UUID tenantId) {
        CraTransparencyConfigEntity tc = transparencyConfigFor(tenantId);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("orgName", tc.getOrgName());
        m.put("disclosureEmail", tc.getDisclosureEmail());
        m.put("disclosureUrl", tc.getDisclosureUrl());
        m.put("publicEnabled", tc.isPublicEnabled());
        return m;
    }

    private CraPublicPortalConfigEntity upsertConfig(UUID tenantId, Map<String, Object> preview,
                                                       Map<String, Object> counts, String source) {
        Instant now = Instant.now();
        CraPublicPortalConfigEntity e = configRepository.findByTenantId(tenantId)
                .orElseGet(CraPublicPortalConfigEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(now);
        }
        e.setTenantId(tenantId);
        e.setOrgName(String.valueOf(preview.get("orgName")));
        e.setDisclosureEmail(preview.get("disclosureEmail") == null
                ? null : String.valueOf(preview.get("disclosureEmail")));
        e.setDisclosureUrl(preview.get("disclosureUrl") == null
                ? null : String.valueOf(preview.get("disclosureUrl")));
        e.setPublicEnabled(Boolean.TRUE.equals(preview.get("publicEnabled"))
                || preview.get("publicEnabled") == null);
        e.setSummaryJson(serializeSummary(counts));
        e.setSource(source);
        e.setUpdatedAt(now);
        return configRepository.save(e);
    }

    private Map<String, Object> buildCounts(UUID tenantId) {
        List<CraProductEntity> active = activeProducts(tenantId);
        List<CraPublicSbomEntity> sboms = publishedSboms(tenantId);
        List<CraPublicDocEntity> docs = publishedDocs(tenantId);
        List<CraPublicRiskClassEntity> riskClasses = publishedRiskClasses(tenantId);
        List<CsafPublicAdvisoryEntity> advisories = publishedAdvisories(tenantId);
        List<CraPublicDossierExcerptEntity> excerpts = publishedExcerpts(tenantId);

        Set<String> dossierProducts = new HashSet<>();
        for (CraPublicDossierExcerptEntity ex : excerpts) {
            dossierProducts.add(ex.getProductRemoteId());
        }

        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("products", active.size());
        counts.put("publishedSboms", sboms.size());
        counts.put("publishedDocs", docs.size());
        counts.put("publishedRiskClasses", riskClasses.size());
        counts.put("publishedAdvisories", advisories.size());
        counts.put("dossierExcerpts", excerpts.size());
        counts.put("dossierProducts", dossierProducts.size());
        return counts;
    }

    private static Map<String, Object> publicLinkMap() {
        Map<String, Object> links = new LinkedHashMap<>();
        links.put("portal", "/api/v1/public/cra/portal");
        links.put("products", "/api/v1/public/cra/products");
        links.put("supportPeriods", "/api/v1/public/cra/support-periods");
        links.put("disclosurePolicy", "/api/v1/public/cra/disclosure-policy");
        links.put("securityTxt", "/api/v1/public/cra/security.txt");
        links.put("transparencySummary", "/api/v1/public/cra/summary");
        links.put("index", "/api/v1/public/cra/index");
        links.put("sboms", "/api/v1/public/cra/sboms");
        links.put("docs", "/api/v1/public/cra/docs");
        links.put("dossiers", "/api/v1/public/cra/dossiers");
        links.put("riskClasses", "/api/v1/public/cra/risk-classes");
        links.put("advisories", "/api/v1/public/cra/advisories");
        links.put("reportMeta", "/api/v1/public/cra/report/meta");
        return links;
    }

    private Map<String, Object> configView(CraPublicPortalConfigEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("orgName", e.getOrgName());
        m.put("disclosureEmail", e.getDisclosureEmail());
        m.put("disclosureUrl", e.getDisclosureUrl());
        m.put("publicEnabled", e.isPublicEnabled());
        m.put("source", e.getSource());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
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

    private List<CraPublicSbomEntity> publishedSboms(UUID tenantId) {
        return tenantId == null
                ? sbomRepository.findByPublishedTrueOrderByProductRemoteIdAsc()
                : sbomRepository.findByTenantIdAndPublishedTrueOrderByProductRemoteIdAsc(tenantId);
    }

    private List<CraPublicDocEntity> publishedDocs(UUID tenantId) {
        return tenantId == null
                ? docRepository.findByPublishedTrueOrderByProductRemoteIdAsc()
                : docRepository.findByTenantIdAndPublishedTrueOrderByProductRemoteIdAsc(tenantId);
    }

    private List<CraPublicRiskClassEntity> publishedRiskClasses(UUID tenantId) {
        return tenantId == null
                ? riskClassRepository.findByPublishedTrueOrderByProductRemoteIdAsc()
                : riskClassRepository.findByTenantIdAndPublishedTrueOrderByProductRemoteIdAsc(tenantId);
    }

    private List<CsafPublicAdvisoryEntity> publishedAdvisories(UUID tenantId) {
        return tenantId == null
                ? advisoryRepository.findByPublishedTrueOrderByRemoteIdAsc()
                : advisoryRepository.findByTenantIdAndPublishedTrueOrderByRemoteIdAsc(tenantId);
    }

    private List<CraPublicDossierExcerptEntity> publishedExcerpts(UUID tenantId) {
        return tenantId == null
                ? excerptRepository.findByPublishedTrueOrderByProductRemoteIdAscSectionCodeAsc()
                : excerptRepository.findByTenantIdAndPublishedTrueOrderByProductRemoteIdAscSectionCodeAsc(tenantId);
    }

    private List<CraPublicPortalConfigEntity> configRowsFor(UUID tenantId) {
        return tenantId == null
                ? configRepository.findAllByOrderByUpdatedAtDesc()
                : configRepository.findByTenantId(tenantId).map(List::of).orElse(List.of());
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, Map<String, Object> counts, String actor) {
        CraPublicPortalSyncRunEntity run = new CraPublicPortalSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setProducts(intVal(counts.get("products")));
        run.setPublishedSboms(intVal(counts.get("publishedSboms")));
        run.setPublishedDocs(intVal(counts.get("publishedDocs")));
        run.setPublishedRiskClasses(intVal(counts.get("publishedRiskClasses")));
        run.setPublishedAdvisories(intVal(counts.get("publishedAdvisories")));
        run.setDossierExcerpts(intVal(counts.get("dossierExcerpts")));
        run.setDetail("portal meta refreshed");
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CraPublicPortalSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CraPublicPortalSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("products", r.getProducts());
            m.put("publishedSboms", r.getPublishedSboms());
            m.put("publishedDocs", r.getPublishedDocs());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private String serializeSummary(Map<String, Object> counts) {
        try {
            String json = mapper.writeValueAsString(counts);
            return json.length() <= SUMMARY_JSON_MAX ? json : json.substring(0, SUMMARY_JSON_MAX);
        } catch (JsonProcessingException e) {
            return "{}";
        }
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
