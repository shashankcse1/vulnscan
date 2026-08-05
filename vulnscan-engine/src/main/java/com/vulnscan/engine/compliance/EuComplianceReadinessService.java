package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuComplianceSnapshotEntity;
import com.vulnscan.core.entity.EuComplianceSyncRunEntity;
import com.vulnscan.core.repository.EuComplianceSnapshotRepository;
import com.vulnscan.core.repository.EuComplianceSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.cnapp.BlindSpotCoverageService;
import com.vulnscan.engine.mssp.MsspEvidencePackService;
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
 * Wave 135 — unified EU compliance readiness control plane lite.
 * Productizes Waves 127/131/132/133/134 into one leadership surface.
 * Not full GRC suite / not notified-body certification product / not ESMA/ENISA filing SaaS.
 */
@Service
public class EuComplianceReadinessService {

    public static final String CUE =
            "EU compliance readiness lite — not full GRC suite / not notified-body certification / not ESMA/ENISA filing SaaS";
    public static final double NEUTRAL_MISSING_SCORE = 50.0;

    private final EuComplianceSnapshotRepository snapshotRepository;
    private final EuComplianceSyncRunRepository syncRunRepository;
    private final AuditService auditService;
    private final CraNis2EvidenceService craEvidenceService;
    private final CsafAdvisoryExportService csafAdvisoryExportService;
    private final CvdDisclosureService cvdDisclosureService;
    private final DoraRegisterOfInformationService doraRegisterOfInformationService;
    private final MsspEvidencePackService msspEvidencePackService;
    private final BlindSpotCoverageService blindSpotCoverageService;
    private final Nis2IncidentNotificationService nis2IncidentNotificationService;
    private final ObjectProvider<CraDeclarationOfConformityService> docServiceProvider;
    private final ObjectProvider<CraPublicDocService> publicDocServiceProvider;
    private final ObjectProvider<CraPublicSbomService> publicSbomServiceProvider;
    private final ObjectProvider<CraPublicDossierExcerptService> publicDossierExcerptServiceProvider;
    private final ObjectProvider<CraPublicTransparencyIndexService> publicIndexServiceProvider;
    private final ObjectProvider<EuArticleTraceabilityService> articleTraceabilityServiceProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public EuComplianceReadinessService(EuComplianceSnapshotRepository snapshotRepository,
                                        EuComplianceSyncRunRepository syncRunRepository,
                                        AuditService auditService,
                                        @Autowired(required = false) CraNis2EvidenceService craEvidenceService,
                                        @Autowired(required = false) CsafAdvisoryExportService csafAdvisoryExportService,
                                        @Autowired(required = false) CvdDisclosureService cvdDisclosureService,
                                        @Autowired(required = false) DoraRegisterOfInformationService doraRegisterOfInformationService,
                                        @Autowired(required = false) MsspEvidencePackService msspEvidencePackService,
                                        @Autowired(required = false) BlindSpotCoverageService blindSpotCoverageService,
                                        @Autowired(required = false) Nis2IncidentNotificationService nis2IncidentNotificationService,
                                        ObjectProvider<CraDeclarationOfConformityService> docServiceProvider,
                                        ObjectProvider<CraPublicDocService> publicDocServiceProvider,
                                        ObjectProvider<CraPublicSbomService> publicSbomServiceProvider,
                                        ObjectProvider<CraPublicDossierExcerptService> publicDossierExcerptServiceProvider,
                                        ObjectProvider<CraPublicTransparencyIndexService> publicIndexServiceProvider,
                                        ObjectProvider<EuArticleTraceabilityService> articleTraceabilityServiceProvider) {
        this.snapshotRepository = snapshotRepository;
        this.syncRunRepository = syncRunRepository;
        this.auditService = auditService;
        this.craEvidenceService = craEvidenceService;
        this.csafAdvisoryExportService = csafAdvisoryExportService;
        this.cvdDisclosureService = cvdDisclosureService;
        this.doraRegisterOfInformationService = doraRegisterOfInformationService;
        this.msspEvidencePackService = msspEvidencePackService;
        this.blindSpotCoverageService = blindSpotCoverageService;
        this.nis2IncidentNotificationService = nis2IncidentNotificationService;
        this.docServiceProvider = docServiceProvider;
        this.publicDocServiceProvider = publicDocServiceProvider;
        this.publicSbomServiceProvider = publicSbomServiceProvider;
        this.publicDossierExcerptServiceProvider = publicDossierExcerptServiceProvider;
        this.publicIndexServiceProvider = publicIndexServiceProvider;
        this.articleTraceabilityServiceProvider = articleTraceabilityServiceProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<Map<String, Object>> modules = buildModules(tenantId);
        return buildReadiness(modules);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> modules(UUID tenantId) {
        List<Map<String, Object>> items = buildModules(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 135);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> snapshot(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> modules = buildModules(tenantId);
        Map<String, Object> readiness = buildReadiness(modules);

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>(readiness);
            out.put("dryRun", true);
            out.put("wouldPersist", true);
            out.put("cue", CUE);
            return out;
        }

        EuComplianceSnapshotEntity snap = persistSnapshot(tenantId, readiness, modules, "LIVE");
        auditService.record("EU_COMPLIANCE_SNAPSHOT", actor, "EuComplianceSnapshot", snap.getId().toString(),
                "score=" + snap.getScorePercent() + " grade=" + snap.getGrade(), tenantId);

        Map<String, Object> out = snapshotView(snap);
        out.put("persisted", true);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listSnapshots(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuComplianceSnapshotEntity s : snapshotsFor(tenantId)) {
            items.add(snapshotView(s));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getSnapshot(UUID id, UUID tenantId) {
        EuComplianceSnapshotEntity s = snapshotRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("snapshot not found"));
        if (tenantId != null && s.getTenantId() != null && !tenantId.equals(s.getTenantId())) {
            throw new IllegalArgumentException("snapshot not found");
        }
        return snapshotView(s);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID tenantId) {
        List<Map<String, Object>> modules = buildModules(tenantId);
        Map<String, Object> readiness = buildReadiness(modules);
        List<Map<String, Object>> gaps = collectGaps(modules);
        List<String> recommendations = buildRecommendations(modules, gaps);

        Map<String, Object> boardPack = new LinkedHashMap<>();
        boardPack.put("format", "EU_COMPLIANCE_BOARD_PACK");
        boardPack.put("wave", 135);
        boardPack.put("generatedAt", Instant.now().toString());
        boardPack.put("tenantId", tenantId == null ? null : tenantId.toString());
        boardPack.put("scorePercent", readiness.get("scorePercent"));
        boardPack.put("grade", readiness.get("grade"));
        boardPack.put("modules", modules);
        boardPack.put("moduleScores", readiness.get("moduleScores"));
        boardPack.put("gaps", gaps);
        boardPack.put("gapCount", gaps.size());
        boardPack.put("recommendations", recommendations);
        boardPack.put("scoringFormula", readiness.get("scoringFormula"));
        boardPack.put("cue", CUE);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "READY");
        out.put("export", boardPack);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> moduleResults = syncModules(forceSeed, dryRun, tenantId, actor);
        int modulesSynced = countSynced(moduleResults);

        if (modulesSynced == 0 && !dryRun) {
            seedSyntheticSnapshot(tenantId);
        }

        EuComplianceSyncRunEntity run = new EuComplianceSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(forceSeed ? "eu-forceSeed" : "eu-sync");
        run.setDryRun(dryRun);
        run.setModulesSynced(modulesSynced);
        run.setSnapshotsCreated(modulesSynced == 0 && !dryRun ? 1 : 0);
        run.setDetail("modules=" + modulesSynced + (forceSeed ? " forceSeed" : ""));
        run.setActor(actor);
        if (!dryRun) syncRunRepository.save(run);

        auditService.record("EU_COMPLIANCE_SYNC", actor, "EuComplianceSyncRun", run.getId().toString(),
                "modulesSynced=" + modulesSynced + " mode=" + run.getMode(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", run.getMode());
        out.put("dryRun", dryRun);
        out.put("modulesSynced", modulesSynced);
        out.put("moduleResults", moduleResults);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> syncResult = sync(
                Map.of("forceSeed", forceSeed, "dryRun", dryRun), tenantId, actor);

        Map<String, Object> snapResult = Map.of("skipped", true);
        if (!dryRun) {
            snapResult = snapshot(Map.of("dryRun", false), tenantId, actor);
        }

        Map<String, Object> readiness = readiness(tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sync", syncResult);
        out.put("snapshot", snapResult);
        out.put("readiness", readiness);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuComplianceSnapshotEntity> snaps = snapshotsFor(tenantId);
        List<Map<String, Object>> modules = buildModules(tenantId);

        int ready = 0, partial = 0, missing = 0;
        for (Map<String, Object> m : modules) {
            switch (String.valueOf(m.get("status"))) {
                case "READY" -> ready++;
                case "PARTIAL" -> partial++;
                default -> missing++;
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("snapshots", snaps.size());
        out.put("latestSnapshot", snaps.isEmpty() ? null : snapshotView(snaps.get(0)));
        out.put("modulesTotal", modules.size());
        out.put("modulesReady", ready);
        out.put("modulesPartial", partial);
        out.put("modulesMissing", missing);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 135);
        out.put("cue", CUE);
        return out;
    }

    // --- module assembly ---

    private List<Map<String, Object>> buildModules(UUID tenantId) {
        List<Map<String, Object>> items = new ArrayList<>();
        items.add(craModule(tenantId));
        items.add(csafModule(tenantId));
        items.add(cvdModule(tenantId));
        items.add(nis2Module(tenantId));
        items.add(doraModule(tenantId));
        items.add(msspModule(tenantId));
        items.add(blindSpotModule(tenantId));
        items.add(docModule(tenantId));
        items.add(publicTransparencyModule(tenantId));
        items.add(articleTraceModule(tenantId));
        return items;
    }

    private Map<String, Object> craModule(UUID tenantId) {
        if (craEvidenceService == null) {
            return missingModule("CRA", "CRA/NIS2 evidence pack (Wave 127)");
        }
        Map<String, Object> r = craEvidenceService.readiness(tenantId);
        double score = num(r, "scorePercent");
        return moduleView("CRA", "CRA/NIS2 evidence pack", score, r, hasData(r, "obligationsTotal"));
    }

    private Map<String, Object> csafModule(UUID tenantId) {
        if (csafAdvisoryExportService == null) {
            return missingModule("CSAF", "CSAF advisory export (Wave 131)");
        }
        Map<String, Object> s = csafAdvisoryExportService.summary(tenantId);
        int total = (int) num(s, "total");
        int published = (int) num(s, "published");
        double score = total == 0 ? 0.0 : round(100.0 * published / total);
        Map<String, Object> detail = new LinkedHashMap<>(s);
        detail.put("scorePercent", score);
        detail.put("derivedFrom", "publishedRatio");
        return moduleView("CSAF", "CSAF advisory export", score, detail, total > 0);
    }

    private Map<String, Object> cvdModule(UUID tenantId) {
        if (cvdDisclosureService == null) {
            return missingModule("CVD", "CRA CVD disclosure (Wave 133)");
        }
        Map<String, Object> r = cvdDisclosureService.readiness(tenantId);
        double score = num(r, "scorePercent");
        return moduleView("CVD", "CRA CVD disclosure", score, r, hasData(r, "openCases") || num(r, "openCases") == 0);
    }

    private Map<String, Object> nis2Module(UUID tenantId) {
        if (nis2IncidentNotificationService == null) {
            return missingModule("NIS2", "NIS2 incident notification (Wave 138)");
        }
        Map<String, Object> r = nis2IncidentNotificationService.readiness(tenantId);
        double score = num(r, "scorePercent");
        return moduleView("NIS2", "NIS2 incident notification", score, r,
                hasData(r, "openIncidents") || num(r, "openIncidents") == 0);
    }

    private Map<String, Object> doraModule(UUID tenantId) {
        if (doraRegisterOfInformationService == null) {
            return missingModule("DORA", "DORA Register of Information (Wave 134)");
        }
        Map<String, Object> r = doraRegisterOfInformationService.readiness(tenantId);
        double score = num(r, "scorePercent");
        return moduleView("DORA", "DORA Register of Information", score, r, hasData(r, "entriesTotal"));
    }

    private Map<String, Object> msspModule(UUID tenantId) {
        if (msspEvidencePackService == null) {
            return missingModule("MSSP", "MSSP evidence pack (Wave 132)");
        }
        Map<String, Object> r = msspEvidencePackService.readiness(tenantId);
        double score = num(r, "scorePercent");
        return moduleView("MSSP", "MSSP evidence pack", score, r, hasData(r, "customersTotal"));
    }

    private Map<String, Object> blindSpotModule(UUID tenantId) {
        if (blindSpotCoverageService == null) {
            return missingModule("BLIND_SPOT", "Blind-spot coverage scorecard (Wave 128, optional)");
        }
        Map<String, Object> s = blindSpotCoverageService.summary(tenantId);
        double blindSpotScore = num(s, "blindSpotScore");
        double contrib = round(100.0 - blindSpotScore);
        Map<String, Object> detail = new LinkedHashMap<>(s);
        detail.put("scorePercent", contrib);
        detail.put("blindSpotScore", blindSpotScore);
        detail.put("derivedFrom", "100-blindSpotScore");
        return moduleView("BLIND_SPOT", "Blind-spot coverage (inverted)", contrib, detail, true);
    }

    private Map<String, Object> docModule(UUID tenantId) {
        CraDeclarationOfConformityService docSvc = docServiceProvider.getIfAvailable();
        if (docSvc == null) {
            return missingModule("DOC", "CRA Declaration of Conformity (Wave 146)");
        }
        Map<String, Object> r = docSvc.readiness(tenantId);
        double score = num(r, "scorePercent");
        CraPublicDocService pubDoc = publicDocServiceProvider.getIfAvailable();
        if (pubDoc != null) {
            Map<String, Object> pub = pubDoc.summary(tenantId);
            r.put("publicPublished", pub.get("published"));
        }
        return moduleView("DOC", "CRA Declaration of Conformity", score, r,
                hasData(r, "signed") || num(r, "docs") > 0);
    }

    private Map<String, Object> publicTransparencyModule(UUID tenantId) {
        CraPublicTransparencyIndexService indexSvc = publicIndexServiceProvider.getIfAvailable();
        if (indexSvc != null) {
            Map<String, Object> r = indexSvc.readiness(tenantId);
            double score = num(r, "scorePercent");
            return moduleView("PUBLIC_TRANSPARENCY", "CRA public transparency index", score, r,
                    intVal(r.get("activeProducts")) > 0);
        }
        CraPublicSbomService sbomSvc = publicSbomServiceProvider.getIfAvailable();
        CraPublicDocService docSvc = publicDocServiceProvider.getIfAvailable();
        CraPublicDossierExcerptService excerptSvc = publicDossierExcerptServiceProvider.getIfAvailable();
        if (sbomSvc == null && docSvc == null && excerptSvc == null) {
            return missingModule("PUBLIC_TRANSPARENCY", "CRA public transparency (Waves 143/151/149/156)");
        }
        int sbomPub = 0, docPub = 0, excerptPub = 0, active = 0;
        if (sbomSvc != null) {
            Map<String, Object> s = sbomSvc.summary(tenantId);
            sbomPub = intVal(s.get("published"));
            active = Math.max(active, intVal(s.get("total")));
        }
        if (docSvc != null) {
            Map<String, Object> s = docSvc.summary(tenantId);
            docPub = intVal(s.get("published"));
            active = Math.max(active, intVal(s.get("total")));
        }
        if (excerptSvc != null) {
            Map<String, Object> s = excerptSvc.summary(tenantId);
            excerptPub = intVal(s.get("published"));
        }
        int components = (sbomPub > 0 ? 1 : 0) + (docPub > 0 ? 1 : 0) + (excerptPub > 0 ? 1 : 0);
        double score = components == 0 ? 0.0 : round(100.0 * components / 3.0);
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("sbomPublished", sbomPub);
        detail.put("docPublished", docPub);
        detail.put("excerptPublished", excerptPub);
        detail.put("derivedFrom", "sbom+doc+excerpt/3");
        detail.put("scorePercent", score);
        return moduleView("PUBLIC_TRANSPARENCY", "CRA public transparency", score, detail,
                sbomPub > 0 || docPub > 0 || excerptPub > 0);
    }

    private Map<String, Object> articleTraceModule(UUID tenantId) {
        EuArticleTraceabilityService svc = articleTraceabilityServiceProvider.getIfAvailable();
        if (svc == null) {
            return missingModule("ARTICLE_TRACE", "EU article traceability registry (Wave 181/182)");
        }
        Map<String, Object> r = svc.readiness(tenantId);
        double score = num(r, "scorePercent");
        return moduleView("ARTICLE_TRACE", "EU article traceability registry", score, r,
                intVal(r.get("articlesTotal")) > 0);
    }

    private Map<String, Object> missingModule(String code, String title) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", code);
        m.put("title", title);
        m.put("status", "MISSING");
        m.put("scorePercent", null);
        m.put("available", false);
        m.put("cue", "Service not available — module skipped in composite score (neutral 50 applied)");
        return m;
    }

    private Map<String, Object> moduleView(String code, String title, double score,
                                           Map<String, Object> detail, boolean hasData) {
        String status;
        if (!hasData && score == 0.0) {
            status = "MISSING";
        } else if (score >= 80.0) {
            status = "READY";
        } else if (score >= 50.0) {
            status = "PARTIAL";
        } else {
            status = "PARTIAL";
        }

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", code);
        m.put("title", title);
        m.put("status", status);
        m.put("scorePercent", score);
        m.put("available", true);
        if (detail.get("cue") != null) m.put("cue", detail.get("cue"));
        if (detail.get("gapCount") != null) m.put("gapCount", detail.get("gapCount"));
        if (detail.get("gaps") != null) m.put("gaps", detail.get("gaps"));
        if (detail.get("gapsCount") != null) m.put("gapsCount", detail.get("gapsCount"));
        return m;
    }

    private Map<String, Object> buildReadiness(List<Map<String, Object>> modules) {
        List<Map<String, Object>> scores = new ArrayList<>();
        List<Map<String, Object>> gaps = collectGaps(modules);
        double sum = 0.0;
        int counted = 0;
        int neutralApplied = 0;

        Double craScore = null, csafScore = null, cvdScore = null, nis2Score = null;
        Double doraScore = null, msspScore = null, blindSpotScore = null;
        Double docScore = null, publicTransparencyScore = null, articleTraceScore = null;

        for (Map<String, Object> m : modules) {
            String code = String.valueOf(m.get("code"));
            boolean available = Boolean.TRUE.equals(m.get("available"));
            double contrib;

            if (!available || "MISSING".equals(m.get("status")) && m.get("scorePercent") == null) {
                contrib = NEUTRAL_MISSING_SCORE;
                neutralApplied++;
            } else {
                contrib = num(m, "scorePercent");
            }

            sum += contrib;
            counted++;

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("code", code);
            row.put("scorePercent", contrib);
            row.put("status", m.get("status"));
            if (!available) row.put("neutralApplied", true);
            scores.add(row);

            switch (code) {
                case "CRA" -> craScore = contrib;
                case "CSAF" -> csafScore = contrib;
                case "CVD" -> cvdScore = contrib;
                case "NIS2" -> nis2Score = contrib;
                case "DORA" -> doraScore = contrib;
                case "MSSP" -> msspScore = contrib;
                case "BLIND_SPOT" -> blindSpotScore = contrib;
                case "DOC" -> docScore = contrib;
                case "PUBLIC_TRANSPARENCY" -> publicTransparencyScore = contrib;
                case "ARTICLE_TRACE" -> articleTraceScore = contrib;
            }
        }

        double composite = counted == 0 ? 0.0 : round(sum / counted);
        String grade = gradeFor(composite);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", composite);
        out.put("grade", grade);
        out.put("craScore", craScore);
        out.put("csafScore", csafScore);
        out.put("cvdScore", cvdScore);
        out.put("nis2Score", nis2Score);
        out.put("doraScore", doraScore);
        out.put("msspScore", msspScore);
        out.put("blindSpotScore", blindSpotScore);
        out.put("docScore", docScore);
        out.put("publicTransparencyScore", publicTransparencyScore);
        out.put("articleTraceScore", articleTraceScore);
        out.put("modules", modules);
        out.put("moduleScores", scores);
        out.put("gaps", gaps.subList(0, Math.min(30, gaps.size())));
        out.put("gapCount", gaps.size());
        out.put("modulesCounted", counted);
        out.put("neutralMissingApplied", neutralApplied);
        out.put("scoringFormula",
                "average(moduleScores); missing/unavailable modules contribute neutral "
                        + (int) NEUTRAL_MISSING_SCORE
                        + "; BLIND_SPOT inverted as 100-blindSpotScore");
        out.put("wave", 135);
        out.put("cue", CUE);
        return out;
    }

    private List<Map<String, Object>> collectGaps(List<Map<String, Object>> modules) {
        List<Map<String, Object>> gaps = new ArrayList<>();
        for (Map<String, Object> m : modules) {
            String code = String.valueOf(m.get("code"));
            if ("MISSING".equals(m.get("status"))) {
                Map<String, Object> gap = new LinkedHashMap<>();
                gap.put("module", code);
                gap.put("code", "MODULE_MISSING");
                gap.put("message", m.get("title") + " not available or no data");
                gaps.add(gap);
                continue;
            }
            Object moduleGaps = m.get("gaps");
            if (moduleGaps instanceof List<?> list) {
                for (Object g : list) {
                    if (g instanceof Map<?, ?> gm) {
                        Map<String, Object> gap = new LinkedHashMap<>();
                        gm.forEach((k, v) -> gap.put(String.valueOf(k), v));
                        gap.put("module", code);
                        gaps.add(gap);
                    }
                }
            }
            if ("PARTIAL".equals(m.get("status"))) {
                Map<String, Object> gap = new LinkedHashMap<>();
                gap.put("module", code);
                gap.put("code", "MODULE_PARTIAL");
                gap.put("scorePercent", m.get("scorePercent"));
                gap.put("message", code + " readiness below READY threshold (80%)");
                gaps.add(gap);
            }
        }
        return gaps;
    }

    private List<String> buildRecommendations(List<Map<String, Object>> modules,
                                              List<Map<String, Object>> gaps) {
        List<String> recs = new ArrayList<>();
        for (Map<String, Object> m : modules) {
            if ("MISSING".equals(m.get("status"))) {
                recs.add("Enable and seed " + m.get("code") + " module: " + m.get("title"));
            } else if ("PARTIAL".equals(m.get("status"))) {
                recs.add("Improve " + m.get("code") + " score from "
                        + m.get("scorePercent") + "% toward 80%+ READY threshold");
            }
        }
        if (gaps.stream().anyMatch(g -> "MODULE_MISSING".equals(g.get("code")))) {
            recs.add("Run POST /compliance/eu/sync with forceSeed to seed lab data across EU modules");
        }
        recs.add("Capture periodic snapshots via POST /compliance/eu/snapshot for auditor trail");
        return recs.subList(0, Math.min(10, recs.size()));
    }

    // --- sync ---

    private Map<String, Object> syncModules(boolean forceSeed, boolean dryRun,
                                            UUID tenantId, String actor) {
        Map<String, Object> results = new LinkedHashMap<>();
        Map<String, Object> body = Map.of("forceSeed", forceSeed, "dryRun", dryRun);

        if (craEvidenceService != null) {
            results.put("CRA", craEvidenceService.syncProducts(
                    Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor));
            if (!dryRun) {
                craEvidenceService.syncObligations(
                        Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            }
        }
        if (csafAdvisoryExportService != null) {
            results.put("CSAF", csafAdvisoryExportService.syncAdvisories(body, tenantId, actor));
        }
        if (cvdDisclosureService != null) {
            results.put("CVD", cvdDisclosureService.syncCases(body, tenantId, actor));
        }
        if (nis2IncidentNotificationService != null) {
            results.put("NIS2", nis2IncidentNotificationService.syncIncidents(body, tenantId, actor));
        }
        if (doraRegisterOfInformationService != null) {
            results.put("DORA", doraRegisterOfInformationService.syncEntries(body, tenantId, actor));
        }
        if (msspEvidencePackService != null) {
            results.put("MSSP", msspEvidencePackService.syncCustomers(body, tenantId, actor));
        }

        return results;
    }

    private int countSynced(Map<String, Object> moduleResults) {
        int n = 0;
        for (Object v : moduleResults.values()) {
            if (v instanceof Map<?, ?> m) {
                Object upserted = m.get("upserted");
                if (upserted instanceof Number num && num.intValue() > 0) {
                    n++;
                }
            }
        }
        return n;
    }

    private void seedSyntheticSnapshot(UUID tenantId) {
        EuComplianceSnapshotEntity snap = new EuComplianceSnapshotEntity();
        snap.setId(UUID.randomUUID());
        snap.setTenantId(tenantId);
        snap.setScorePercent(NEUTRAL_MISSING_SCORE);
        snap.setGrade(gradeFor(NEUTRAL_MISSING_SCORE));
        snap.setSource("SEED");
        snap.setSummaryJson(toJson(Map.of(
                "seed", true,
                "message", "Synthetic lab snapshot — run module syncs for live scores")));
        snap.setGapsJson("[]");
        snapshotRepository.save(snap);
    }

    private EuComplianceSnapshotEntity persistSnapshot(UUID tenantId,
                                                       Map<String, Object> readiness,
                                                       List<Map<String, Object>> modules,
                                                       String source) {
        EuComplianceSnapshotEntity snap = new EuComplianceSnapshotEntity();
        snap.setId(UUID.randomUUID());
        snap.setTenantId(tenantId);
        snap.setScorePercent(num(readiness, "scorePercent"));
        snap.setGrade(String.valueOf(readiness.get("grade")));
        snap.setCraScore(toDouble(readiness.get("craScore")));
        snap.setCsafScore(toDouble(readiness.get("csafScore")));
        snap.setCvdScore(toDouble(readiness.get("cvdScore")));
        snap.setDoraScore(toDouble(readiness.get("doraScore")));
        snap.setMsspScore(toDouble(readiness.get("msspScore")));
        snap.setBlindSpotScore(toDouble(readiness.get("blindSpotScore")));
        snap.setGapsJson(truncateJson(toJson(readiness.get("gaps")), 8000));
        // Compact summary — full module detail exceeds VARCHAR(16384) once NIS2 is included
        List<Map<String, Object>> compactModules = new ArrayList<>();
        for (Map<String, Object> m : modules) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("code", m.get("code"));
            row.put("status", m.get("status"));
            row.put("scorePercent", m.get("scorePercent"));
            compactModules.add(row);
        }
        Map<String, Object> compact = new LinkedHashMap<>();
        compact.put("scorePercent", readiness.get("scorePercent"));
        compact.put("grade", readiness.get("grade"));
        compact.put("nis2Score", readiness.get("nis2Score"));
        compact.put("modulesCounted", readiness.get("modulesCounted"));
        compact.put("gapCount", readiness.get("gapCount"));
        compact.put("modules", compactModules);
        snap.setSummaryJson(truncateJson(toJson(compact), 16000));
        snap.setSource(source);
        return snapshotRepository.save(snap);
    }

    // --- views ---

    private Map<String, Object> snapshotView(EuComplianceSnapshotEntity s) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", s.getId().toString());
        out.put("tenantId", s.getTenantId() == null ? null : s.getTenantId().toString());
        out.put("scorePercent", s.getScorePercent());
        out.put("grade", s.getGrade());
        out.put("craScore", s.getCraScore());
        out.put("csafScore", s.getCsafScore());
        out.put("cvdScore", s.getCvdScore());
        out.put("doraScore", s.getDoraScore());
        out.put("msspScore", s.getMsspScore());
        out.put("blindSpotScore", s.getBlindSpotScore());
        out.put("source", s.getSource());
        out.put("createdAt", s.getCreatedAt() == null ? null : s.getCreatedAt().toString());
        if (s.getGapsJson() != null) {
            try {
                out.put("gaps", mapper.readValue(s.getGapsJson(), List.class));
            } catch (JsonProcessingException ignored) {
                out.put("gapsJson", s.getGapsJson());
            }
        }
        return out;
    }

    private List<EuComplianceSnapshotEntity> snapshotsFor(UUID tenantId) {
        if (tenantId == null) {
            return snapshotRepository.findAllByOrderByCreatedAtDesc();
        }
        return snapshotRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<EuComplianceSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuComplianceSyncRunEntity r : runs) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", r.getId().toString());
            row.put("mode", r.getMode());
            row.put("dryRun", r.isDryRun());
            row.put("modulesSynced", r.getModulesSynced());
            row.put("snapshotsCreated", r.getSnapshotsCreated());
            row.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(row);
            if (out.size() >= limit) break;
        }
        return out;
    }

    // --- helpers ---

    public static String gradeFor(double score) {
        if (score >= 90.0) return "A";
        if (score >= 80.0) return "B";
        if (score >= 70.0) return "C";
        if (score >= 60.0) return "D";
        return "F";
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

    private static double num(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (v instanceof Number n) return n.doubleValue();
        if (v == null) return 0.0;
        try {
            return Double.parseDouble(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0.0;
        }
    }

    private static boolean hasData(Map<String, Object> m, String key) {
        return num(m, key) > 0;
    }

    private static Double toDouble(Object v) {
        if (v == null) return null;
        if (v instanceof Number n) return n.doubleValue();
        try {
            return Double.parseDouble(String.valueOf(v));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private String toJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            return "{}";
        }
    }

    private static String truncateJson(String json, int max) {
        if (json == null) return "{}";
        if (json.length() <= max) return json;
        return json.substring(0, Math.max(0, max - 3)) + "...";
    }
}
