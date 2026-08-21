package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.ci.CiDxEvidenceBoardService;
import com.vulnscan.engine.ci.SarifMergeBoardService;
import com.vulnscan.engine.license.LicenseComplianceOpsService;
import com.vulnscan.engine.enhancement.EnhancementBacklogEvidenceBoardService;
import com.vulnscan.engine.enhancement.EnhancementEvalBuyerEvidenceBoardService;
import com.vulnscan.engine.ops.ContinuousAssuranceEvidenceBoardService;
import com.vulnscan.engine.ops.CraManufacturerEvidenceBoardService;
import com.vulnscan.engine.ops.IntegrationHealthEvidenceBoardService;
import com.vulnscan.engine.ops.DoraIctContinuityEvidenceBoardService;
import com.vulnscan.engine.ops.Nis2EntityContinuityEvidenceBoardService;
import com.vulnscan.engine.ops.AspmFindingLifecycleEvidenceBoardService;
import com.vulnscan.engine.ops.SbomVexContinuityEvidenceBoardService;
import com.vulnscan.engine.ops.SovereignContinuityEvidenceBoardService;
import com.vulnscan.engine.ops.CspmKspmContinuityEvidenceBoardService;
import com.vulnscan.engine.ops.RuntimeCdrContinuityEvidenceBoardService;
import com.vulnscan.engine.ops.SupplyChainContinuityEvidenceBoardService;
import com.vulnscan.engine.ops.OperatorEvidenceBoardService;
import com.vulnscan.engine.ops.ScalePolishEvidenceBoardService;
import com.vulnscan.engine.ops.SovereignTrustEvidenceBoardService;
import com.vulnscan.engine.sbom.SbomFreshnessOpsService;
import com.vulnscan.engine.cspm.CspmEvidenceBoardService;
import com.vulnscan.engine.runtime.RuntimeEvidenceBoardService;
import com.vulnscan.engine.supplychain.OpenssfScorecardEvaluateService;
import com.vulnscan.engine.supplychain.ReleaseChecklistService;
import com.vulnscan.engine.supplychain.SlsaLevelTrackerService;
import com.vulnscan.engine.vex.OpenVexCatalogSyncService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 306/…/516/530 — CI gate dimensions through … + ART13/CVD/DOCSHELL/SUPPORT + ENH (catalog to 8000).
 * HTTP 200 + passed:false for jq-based CI; not SOAR / not notified-body.
 */
@Service
public class EuEvidenceGapGateService {

    public static final String CUE =
            "EU evidence gap CI gate lite — CRA/NIS2 + SARIF + Art.20/21 + SBOM/VEX/LICENSE"
                    + " + SCORECARD/SLSA/RELEASE + CSPM/KSPM + RUNTIME/CDR/FALCO + CI/DX/PIPELINE"
                    + " + DOC/PORTAL/AUTHORITY/TLPT + SCALE/BACKUP/HEALTH/EXPORT"
                    + " + OPS/AIRGAP/ISOLATION/METRICS + CONNECTOR/RETENTION/RBAC/UPGRADE"
                    + " + RESIDENCY/BOUNDARY/WEBHOOK/ASPM + ASSURANCE/COUNSEL/HANDOFF/TREND"
                    + " + ART13/CVD/DOCSHELL/SUPPORT + ENH + EVAL/BUYER + CLASSIF/ART23/CSIRT/XBORDER"
                    + " + ICTREG/TPP/MAJOR/RESIL + LOCALITY/SCHREMS/EGRESS/OFFFEED"
                    + " + TRIAGE/DEDUPE/OWNR/FSLA + BOMINV/VDR/CSAF/CELIC"
                    + " + GUAC/BLAST/ALLSTAR/ZIZMOR + SCOUT/STEAM/TOXIC/ADMITR"
                    + " + WAZUH/OSQUERY/ATTCK/DRIFT;"
                    + " not SOAR / not notified-body / not ENISA / not Gartner / not GHAS / not DR SaaS";

    private final ObjectProvider<CraNis2EvidenceService> craNis2Provider;
    private final ObjectProvider<EuArticleTraceabilityService> articleProvider;
    private final ObjectProvider<EuCounselPackService> counselProvider;
    private final ObjectProvider<SarifMergeBoardService> sarifMergeProvider;
    private final ObjectProvider<Nis2Art21MeasuresService> art21Provider;
    private final ObjectProvider<SbomFreshnessOpsService> sbomFreshnessProvider;
    private final ObjectProvider<OpenVexCatalogSyncService> openVexCatalogProvider;
    private final ObjectProvider<LicenseComplianceOpsService> licenseOpsProvider;
    private final ObjectProvider<OpenssfScorecardEvaluateService> scorecardProvider;
    private final ObjectProvider<SlsaLevelTrackerService> slsaProvider;
    private final ObjectProvider<ReleaseChecklistService> releaseProvider;
    private final ObjectProvider<CspmEvidenceBoardService> cspmBoardProvider;
    private final ObjectProvider<RuntimeEvidenceBoardService> runtimeBoardProvider;
    private final ObjectProvider<CiDxEvidenceBoardService> ciDxBoardProvider;
    private final ObjectProvider<EuProductizationEvidenceBoardService> productizationBoardProvider;
    private final ObjectProvider<ScalePolishEvidenceBoardService> scalePolishBoardProvider;
    private final ObjectProvider<OperatorEvidenceBoardService> operatorBoardProvider;
    private final ObjectProvider<IntegrationHealthEvidenceBoardService> integrationHealthBoardProvider;
    private final ObjectProvider<SovereignTrustEvidenceBoardService> sovereignTrustBoardProvider;
    private final ObjectProvider<ContinuousAssuranceEvidenceBoardService> continuousAssuranceBoardProvider;
    private final ObjectProvider<CraManufacturerEvidenceBoardService> craManufacturerBoardProvider;
    private final ObjectProvider<EnhancementBacklogEvidenceBoardService> enhancementBacklogBoardProvider;
    private final ObjectProvider<EnhancementEvalBuyerEvidenceBoardService> enhancementEvalBuyerBoardProvider;
    private final ObjectProvider<Nis2EntityContinuityEvidenceBoardService> nis2EntityContinuityBoardProvider;
    private final ObjectProvider<DoraIctContinuityEvidenceBoardService> doraIctContinuityBoardProvider;
    private final ObjectProvider<SovereignContinuityEvidenceBoardService> sovereignContinuityBoardProvider;
    private final ObjectProvider<AspmFindingLifecycleEvidenceBoardService> aspmFindingLifecycleBoardProvider;
    private final ObjectProvider<SbomVexContinuityEvidenceBoardService> sbomVexContinuityBoardProvider;
    private final ObjectProvider<SupplyChainContinuityEvidenceBoardService> supplyChainContinuityBoardProvider;
    private final ObjectProvider<CspmKspmContinuityEvidenceBoardService> cspmKspmContinuityBoardProvider;
    private final ObjectProvider<RuntimeCdrContinuityEvidenceBoardService> runtimeCdrContinuityBoardProvider;
    private final AuditService auditService;

    public EuEvidenceGapGateService(ObjectProvider<CraNis2EvidenceService> craNis2Provider,
                                    ObjectProvider<EuArticleTraceabilityService> articleProvider,
                                    ObjectProvider<EuCounselPackService> counselProvider,
                                    ObjectProvider<SarifMergeBoardService> sarifMergeProvider,
                                    ObjectProvider<Nis2Art21MeasuresService> art21Provider,
                                    ObjectProvider<SbomFreshnessOpsService> sbomFreshnessProvider,
                                    ObjectProvider<OpenVexCatalogSyncService> openVexCatalogProvider,
                                    ObjectProvider<LicenseComplianceOpsService> licenseOpsProvider,
                                    ObjectProvider<OpenssfScorecardEvaluateService> scorecardProvider,
                                    ObjectProvider<SlsaLevelTrackerService> slsaProvider,
                                    ObjectProvider<ReleaseChecklistService> releaseProvider,
                                    ObjectProvider<CspmEvidenceBoardService> cspmBoardProvider,
                                    ObjectProvider<RuntimeEvidenceBoardService> runtimeBoardProvider,
                                    ObjectProvider<CiDxEvidenceBoardService> ciDxBoardProvider,
                                    ObjectProvider<EuProductizationEvidenceBoardService> productizationBoardProvider,
                                    ObjectProvider<ScalePolishEvidenceBoardService> scalePolishBoardProvider,
                                    ObjectProvider<OperatorEvidenceBoardService> operatorBoardProvider,
                                    ObjectProvider<IntegrationHealthEvidenceBoardService> integrationHealthBoardProvider,
                                    ObjectProvider<SovereignTrustEvidenceBoardService> sovereignTrustBoardProvider,
                                    ObjectProvider<ContinuousAssuranceEvidenceBoardService> continuousAssuranceBoardProvider,
                                    ObjectProvider<CraManufacturerEvidenceBoardService> craManufacturerBoardProvider,
                                    ObjectProvider<EnhancementBacklogEvidenceBoardService> enhancementBacklogBoardProvider,
                                    ObjectProvider<EnhancementEvalBuyerEvidenceBoardService> enhancementEvalBuyerBoardProvider,
                                    ObjectProvider<Nis2EntityContinuityEvidenceBoardService> nis2EntityContinuityBoardProvider,
                                    ObjectProvider<DoraIctContinuityEvidenceBoardService> doraIctContinuityBoardProvider,
                                    ObjectProvider<SovereignContinuityEvidenceBoardService> sovereignContinuityBoardProvider,
                                    ObjectProvider<AspmFindingLifecycleEvidenceBoardService> aspmFindingLifecycleBoardProvider,
                                    ObjectProvider<SbomVexContinuityEvidenceBoardService> sbomVexContinuityBoardProvider,
                                    ObjectProvider<SupplyChainContinuityEvidenceBoardService> supplyChainContinuityBoardProvider,
                                    ObjectProvider<CspmKspmContinuityEvidenceBoardService> cspmKspmContinuityBoardProvider,
                                    ObjectProvider<RuntimeCdrContinuityEvidenceBoardService> runtimeCdrContinuityBoardProvider,
                                    AuditService auditService) {
        this.craNis2Provider = craNis2Provider;
        this.articleProvider = articleProvider;
        this.counselProvider = counselProvider;
        this.sarifMergeProvider = sarifMergeProvider;
        this.art21Provider = art21Provider;
        this.sbomFreshnessProvider = sbomFreshnessProvider;
        this.openVexCatalogProvider = openVexCatalogProvider;
        this.licenseOpsProvider = licenseOpsProvider;
        this.scorecardProvider = scorecardProvider;
        this.slsaProvider = slsaProvider;
        this.releaseProvider = releaseProvider;
        this.cspmBoardProvider = cspmBoardProvider;
        this.runtimeBoardProvider = runtimeBoardProvider;
        this.ciDxBoardProvider = ciDxBoardProvider;
        this.productizationBoardProvider = productizationBoardProvider;
        this.scalePolishBoardProvider = scalePolishBoardProvider;
        this.operatorBoardProvider = operatorBoardProvider;
        this.integrationHealthBoardProvider = integrationHealthBoardProvider;
        this.sovereignTrustBoardProvider = sovereignTrustBoardProvider;
        this.continuousAssuranceBoardProvider = continuousAssuranceBoardProvider;
        this.craManufacturerBoardProvider = craManufacturerBoardProvider;
        this.enhancementBacklogBoardProvider = enhancementBacklogBoardProvider;
        this.enhancementEvalBuyerBoardProvider = enhancementEvalBuyerBoardProvider;
        this.nis2EntityContinuityBoardProvider = nis2EntityContinuityBoardProvider;
        this.doraIctContinuityBoardProvider = doraIctContinuityBoardProvider;
        this.sovereignContinuityBoardProvider = sovereignContinuityBoardProvider;
        this.aspmFindingLifecycleBoardProvider = aspmFindingLifecycleBoardProvider;
        this.sbomVexContinuityBoardProvider = sbomVexContinuityBoardProvider;
        this.supplyChainContinuityBoardProvider = supplyChainContinuityBoardProvider;
        this.cspmKspmContinuityBoardProvider = cspmKspmContinuityBoardProvider;
        this.runtimeCdrContinuityBoardProvider = runtimeCdrContinuityBoardProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int maxGaps = 0;
        if (body != null && body.get("maxGaps") != null) {
            try {
                maxGaps = Integer.parseInt(String.valueOf(body.get("maxGaps")));
            } catch (Exception ignored) {
                maxGaps = 0;
            }
        }
        List<String> failOn = List.of("CRA", "NIS2");
        if (body != null && body.get("failOn") instanceof List<?> list && !list.isEmpty()) {
            List<String> custom = new ArrayList<>();
            for (Object o : list) custom.add(String.valueOf(o).trim().toUpperCase(Locale.ROOT));
            failOn = custom;
        }

        List<Map<String, Object>> gaps = new ArrayList<>();
        Map<String, Object> frameworks = new LinkedHashMap<>();

        if (failOn.contains("CRA") || failOn.contains("NIS2") || failOn.contains("ALL")) {
            CraNis2EvidenceService cra = craNis2Provider.getIfAvailable();
            if (cra != null) {
                Map<String, Object> readiness = cra.readiness(tenantId);
                frameworks.put("craNis2", readiness);
                int gapCount = intVal(readiness.get("gapCount"));
                Object gapList = readiness.get("gaps");
                if (gapList instanceof List<?> gl) {
                    for (Object g : gl) {
                        Map<String, Object> row = new LinkedHashMap<>();
                        row.put("framework", "CRA/NIS2");
                        row.put("gap", g);
                        gaps.add(row);
                    }
                } else if (gapCount > 0) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("framework", "CRA/NIS2");
                    row.put("gap", "readiness gapCount=" + gapCount);
                    gaps.add(row);
                }
            } else {
                gaps.add(Map.of("framework", "CRA/NIS2", "gap", "CraNis2EvidenceService unavailable"));
            }
        }

        if (failOn.contains("CRA") || failOn.contains("NIS2") || failOn.contains("ARTICLES") || failOn.contains("ALL")) {
            EuArticleTraceabilityService articles = articleProvider.getIfAvailable();
            if (articles != null) {
                Map<String, Object> readiness = articles.readiness(tenantId);
                frameworks.put("articles", readiness);
                int gapCount = intVal(readiness.get("gapCount"));
                Object gapList = readiness.get("gaps");
                if (gapList instanceof List<?> gl) {
                    for (Object g : gl) {
                        gaps.add(Map.of("framework", "ARTICLES", "gap", g));
                    }
                } else if (gapCount > 0) {
                    gaps.add(Map.of("framework", "ARTICLES", "gap", "article gapCount=" + gapCount));
                }
            }
        }

        if (body != null && Boolean.parseBoolean(String.valueOf(body.getOrDefault("includeCounsel", "false")))) {
            EuCounselPackService counsel = counselProvider.getIfAvailable();
            if (counsel != null) {
                Map<String, Object> brief = counsel.gapBrief(tenantId, "en");
                frameworks.put("counselGapBrief", brief);
                int gapCount = intVal(brief.get("gapCount"));
                if (gapCount > 0) {
                    gaps.add(Map.of("framework", "COUNSEL", "gap", "counsel gapCount=" + gapCount));
                }
            }
        }

        if (failOn.contains("SARIF") || failOn.contains("EU_TAGS") || failOn.contains("ALL")) {
            SarifMergeBoardService sarif = sarifMergeProvider.getIfAvailable();
            int maxUntagged = 0;
            if (body != null && body.get("maxUntagged") != null) {
                try {
                    maxUntagged = Integer.parseInt(String.valueOf(body.get("maxUntagged")));
                } catch (Exception ignored) {
                    maxUntagged = 0;
                }
            }
            int minTagged = 0;
            if (body != null && body.get("minTagged") != null) {
                try {
                    minTagged = Integer.parseInt(String.valueOf(body.get("minTagged")));
                } catch (Exception ignored) {
                    minTagged = 0;
                }
            }
            if (sarif == null) {
                gaps.add(Map.of("framework", "SARIF", "gap", "SarifMergeBoardService unavailable"));
            } else {
                Map<String, Object> excerpt = sarif.excerpt(tenantId);
                frameworks.put("sarifMerge", excerpt);
                int itemCount = intVal(excerpt.get("itemCount"));
                int taggedCount = intVal(excerpt.get("taggedCount"));
                int untagged = Math.max(0, itemCount - taggedCount);
                if (itemCount == 0) {
                    gaps.add(Map.of("framework", "SARIF", "gap", "SARIF merge board empty — sync+tag-articles first"));
                } else {
                    if (untagged > maxUntagged) {
                        gaps.add(Map.of("framework", "SARIF", "gap",
                                "untagged=" + untagged + " exceeds maxUntagged=" + maxUntagged));
                    }
                    if (taggedCount < minTagged) {
                        gaps.add(Map.of("framework", "SARIF", "gap",
                                "taggedCount=" + taggedCount + " below minTagged=" + minTagged));
                    }
                    if (body != null && body.get("requireArticles") instanceof List<?> req && !req.isEmpty()) {
                        Map<?, ?> byArticle = excerpt.get("byArticle") instanceof Map<?, ?> m
                                ? m : Map.of();
                        for (Object o : req) {
                            String art = String.valueOf(o);
                            if (!byArticle.containsKey(art) || intVal(byArticle.get(art)) == 0) {
                                gaps.add(Map.of("framework", "SARIF", "gap", "missing required article tag " + art));
                            }
                        }
                    }
                }
            }
        }

        if (failOn.contains("ART20") || failOn.contains("SCA") || failOn.contains("ALL")) {
            CraNis2EvidenceService cra = craNis2Provider.getIfAvailable();
            int minArt20 = 1;
            if (body != null && body.get("minArt20Evidence") != null) {
                try {
                    minArt20 = Integer.parseInt(String.valueOf(body.get("minArt20Evidence")));
                } catch (Exception ignored) {
                    minArt20 = 1;
                }
            }
            if (cra == null) {
                gaps.add(Map.of("framework", "ART20", "gap", "CraNis2EvidenceService unavailable"));
            } else {
                Map<String, Object> listed = cra.listObligations(tenantId, null, "CRA", null, 200);
                @SuppressWarnings("unchecked")
                List<Map<String, Object>> items = listed.get("items") instanceof List<?> l
                        ? (List<Map<String, Object>>) l : List.of();
                int art20Total = 0;
                int art20Met = 0;
                for (Map<String, Object> o : items) {
                    String code = String.valueOf(o.getOrDefault("code", ""));
                    if (!"CRA-Art20-sbom".equals(code) && !code.startsWith("CRA-Art20")) {
                        continue;
                    }
                    art20Total++;
                    if ("MET".equalsIgnoreCase(String.valueOf(o.getOrDefault("status", "")))) {
                        art20Met++;
                    }
                }
                Map<String, Object> art20 = new LinkedHashMap<>();
                art20.put("art20Obligations", art20Total);
                art20.put("art20Met", art20Met);
                art20.put("minArt20Evidence", minArt20);
                frameworks.put("art20Sca", art20);
                if (art20Total == 0) {
                    gaps.add(Map.of("framework", "ART20", "gap",
                            "no CRA-Art20 / SBOM obligations — sync products+obligations or apply from-trivy/from-grype first"));
                } else if (art20Met < minArt20) {
                    gaps.add(Map.of("framework", "ART20", "gap",
                            "art20Met=" + art20Met + " below minArt20Evidence=" + minArt20));
                }
            }
        }

        if (failOn.contains("ART21") || failOn.contains("MEASURES") || failOn.contains("ALL")) {
            Nis2Art21MeasuresService art21 = art21Provider.getIfAvailable();
            int minArt21 = 1;
            if (body != null && body.get("minArt21Present") != null) {
                try {
                    minArt21 = Integer.parseInt(String.valueOf(body.get("minArt21Present")));
                } catch (Exception ignored) {
                    minArt21 = 1;
                }
            }
            if (art21 == null) {
                gaps.add(Map.of("framework", "ART21", "gap", "Nis2Art21MeasuresService unavailable"));
            } else {
                Map<String, Object> sum = art21.summary(tenantId);
                frameworks.put("art21Measures", sum);
                int present = intVal(sum.get("present"));
                int total = intVal(sum.get("measures"));
                if (total == 0) {
                    gaps.add(Map.of("framework", "ART21", "gap",
                            "no Art.21 measures — sync measures or apply from-kube-hunter/osquery/falco first"));
                } else if (present < minArt21) {
                    gaps.add(Map.of("framework", "ART21", "gap",
                            "art21Present=" + present + " below minArt21Present=" + minArt21));
                }
            }
        }

        if (failOn.contains("SBOM") || failOn.contains("FRESHNESS") || failOn.contains("ALL")) {
            SbomFreshnessOpsService freshness = sbomFreshnessProvider.getIfAvailable();
            int maxStale = 0;
            if (body != null && body.get("maxStaleSboms") != null) {
                try {
                    maxStale = Integer.parseInt(String.valueOf(body.get("maxStaleSboms")));
                } catch (Exception ignored) {
                    maxStale = 0;
                }
            }
            if (freshness == null) {
                gaps.add(Map.of("framework", "SBOM", "gap", "SbomFreshnessOpsService unavailable"));
            } else {
                Map<String, Object> overview = freshness.overview(tenantId, 100);
                frameworks.put("sbomFreshness", overview);
                int stale = intVal(overview.get("stale"));
                int count = intVal(overview.get("count"));
                if (count == 0) {
                    gaps.add(Map.of("framework", "SBOM", "gap",
                            "no SBOMs in inventory — upload/generate CycloneDX first"));
                } else if (stale > maxStale) {
                    gaps.add(Map.of("framework", "SBOM", "gap",
                            "staleSboms=" + stale + " above maxStaleSboms=" + maxStale));
                }
            }
        }

        if (failOn.contains("VEX") || failOn.contains("OPENVEX") || failOn.contains("ALL")) {
            OpenVexCatalogSyncService vex = openVexCatalogProvider.getIfAvailable();
            int minStatements = 1;
            if (body != null && body.get("minVexStatements") != null) {
                try {
                    minStatements = Integer.parseInt(String.valueOf(body.get("minVexStatements")));
                } catch (Exception ignored) {
                    minStatements = 1;
                }
            }
            if (vex == null) {
                gaps.add(Map.of("framework", "VEX", "gap", "OpenVexCatalogSyncService unavailable"));
            } else {
                Map<String, Object> summary = vex.summary(tenantId);
                frameworks.put("openVex", summary);
                int statements = intVal(summary.get("statements"));
                if (statements < minStatements) {
                    gaps.add(Map.of("framework", "VEX", "gap",
                            "vexStatements=" + statements + " below minVexStatements=" + minStatements
                                    + " — sync OpenVEX catalog or import CSAF VEX"));
                }
            }
        }

        if (failOn.contains("LICENSE") || failOn.contains("LICENCES") || failOn.contains("ALL")) {
            LicenseComplianceOpsService licenses = licenseOpsProvider.getIfAvailable();
            int maxDenied = 0;
            if (body != null && body.get("maxDeniedLicenses") != null) {
                try {
                    maxDenied = Integer.parseInt(String.valueOf(body.get("maxDeniedLicenses")));
                } catch (Exception ignored) {
                    maxDenied = 0;
                }
            }
            if (licenses == null) {
                gaps.add(Map.of("framework", "LICENSE", "gap", "LicenseComplianceOpsService unavailable"));
            } else {
                Map<String, Object> summary = licenses.summary(tenantId, null);
                frameworks.put("licenseCompliance", summary);
                int denied = intVal(summary.get("denied"));
                if (denied > maxDenied) {
                    gaps.add(Map.of("framework", "LICENSE", "gap",
                            "deniedLicenses=" + denied + " above maxDeniedLicenses=" + maxDenied));
                }
            }
        }

        if (failOn.contains("SCORECARD") || failOn.contains("OPENSF") || failOn.contains("ALL")) {
            OpenssfScorecardEvaluateService scorecard = scorecardProvider.getIfAvailable();
            double minScore = 5.0;
            if (body != null && body.get("minScore") != null) {
                try {
                    minScore = Double.parseDouble(String.valueOf(body.get("minScore")));
                } catch (Exception ignored) {
                    minScore = 5.0;
                }
            }
            int maxFailures = 0;
            if (body != null && body.get("maxScorecardFailures") != null) {
                try {
                    maxFailures = Integer.parseInt(String.valueOf(body.get("maxScorecardFailures")));
                } catch (Exception ignored) {
                    maxFailures = 0;
                }
            }
            if (scorecard == null) {
                gaps.add(Map.of("framework", "SCORECARD", "gap", "OpenssfScorecardEvaluateService unavailable"));
            } else {
                Map<String, Object> ev = scorecard.evaluate(
                        Map.of("dryRun", true, "forceSeed", true, "minScore", minScore), tenantId, actor);
                frameworks.put("openssfScorecard", Map.of(
                        "passed", ev.get("passed"),
                        "failureCount", ev.get("failureCount"),
                        "repoCount", ev.get("repoCount"),
                        "minScore", minScore));
                int failures = intVal(ev.get("failureCount"));
                if (failures > maxFailures) {
                    gaps.add(Map.of("framework", "SCORECARD", "gap",
                            "scorecardFailures=" + failures + " above maxScorecardFailures=" + maxFailures
                                    + " (minScore=" + minScore + ")"));
                }
            }
        }

        if (failOn.contains("SLSA") || failOn.contains("ALL")) {
            SlsaLevelTrackerService slsa = slsaProvider.getIfAvailable();
            int minLevel = 2;
            if (body != null && body.get("minSlsaLevel") != null) {
                try {
                    minLevel = Integer.parseInt(String.valueOf(body.get("minSlsaLevel")));
                } catch (Exception ignored) {
                    minLevel = 2;
                }
            }
            int maxBelow = 0;
            if (body != null && body.get("maxSlsaBelowMin") != null) {
                try {
                    maxBelow = Integer.parseInt(String.valueOf(body.get("maxSlsaBelowMin")));
                } catch (Exception ignored) {
                    maxBelow = 0;
                }
            }
            if (slsa == null) {
                gaps.add(Map.of("framework", "SLSA", "gap", "SlsaLevelTrackerService unavailable"));
            } else {
                slsa.sync(Map.of("dryRun", false, "forceSeed", true), tenantId, actor);
                Map<String, Object> board = slsa.board(Map.of("minLevel", minLevel), tenantId);
                frameworks.put("slsaLevelBoard", Map.of(
                        "passed", board.get("passed"),
                        "belowMin", board.get("belowMin"),
                        "subjectCount", board.get("subjectCount"),
                        "minLevel", minLevel));
                int below = intVal(board.get("belowMin"));
                if (below > maxBelow) {
                    gaps.add(Map.of("framework", "SLSA", "gap",
                            "slsaBelowMin=" + below + " above maxSlsaBelowMin=" + maxBelow
                                    + " (minLevel=" + minLevel + ")"));
                }
            }
        }

        if (failOn.contains("RELEASE") || failOn.contains("CHECKLIST") || failOn.contains("ALL")) {
            ReleaseChecklistService release = releaseProvider.getIfAvailable();
            int maxFailed = 0;
            if (body != null && body.get("maxFailedChecks") != null) {
                try {
                    maxFailed = Integer.parseInt(String.valueOf(body.get("maxFailedChecks")));
                } catch (Exception ignored) {
                    maxFailed = 0;
                }
            }
            if (release == null) {
                gaps.add(Map.of("framework", "RELEASE", "gap", "ReleaseChecklistService unavailable"));
            } else {
                Map<String, Object> bodyCopy = new LinkedHashMap<>();
                if (body != null) bodyCopy.putAll(body);
                bodyCopy.putIfAbsent("dryRun", true);
                bodyCopy.put("maxFailedChecks", maxFailed);
                Map<String, Object> ev = release.evaluate(bodyCopy, tenantId, actor);
                frameworks.put("releaseChecklist", Map.of(
                        "passed", ev.get("passed"),
                        "failedChecks", ev.get("failedChecks"),
                        "checkCount", ev.get("checkCount")));
                if (!Boolean.TRUE.equals(ev.get("passed"))) {
                    gaps.add(Map.of("framework", "RELEASE", "gap",
                            "releaseChecklist failedChecks=" + ev.get("failedChecks")
                                    + " above maxFailedChecks=" + maxFailed));
                }
            }
        }

        if (failOn.contains("CSPM") || failOn.contains("KSPM") || failOn.contains("PROWLER")
                || failOn.contains("CLOUD") || failOn.contains("ADMISSION") || failOn.contains("ALL")) {
            CspmEvidenceBoardService boardSvc = cspmBoardProvider.getIfAvailable();
            int maxCspmFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxCspmFails") != null) {
                try {
                    maxCspmFails = Integer.parseInt(String.valueOf(body.get("maxCspmFails")));
                } catch (Exception ignored) {
                    maxCspmFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minCspmSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minCspmSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "CSPM", "gap", "CspmEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                frameworks.put("cspmBoard", Map.of(
                        "sensorCount", board.get("sensorCount"),
                        "totalFailed", board.get("totalFailed"),
                        "wave", board.get("wave")));
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", "CSPM", "gap",
                            "cspmSensors=" + sensors + " below minCspmSensors=" + minSensors));
                }
                if (failed > maxCspmFails) {
                    gaps.add(Map.of("framework", failOn.contains("KSPM") && !failOn.contains("CSPM")
                                    ? "KSPM" : "CSPM",
                            "gap", "cspmFailed=" + failed + " above maxCspmFails=" + maxCspmFails));
                }
            }
        }

        if (failOn.contains("RUNTIME") || failOn.contains("CDR") || failOn.contains("FALCO")
                || failOn.contains("ALL")) {
            RuntimeEvidenceBoardService boardSvc = runtimeBoardProvider.getIfAvailable();
            int maxRuntimeFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxRuntimeFails") != null) {
                try {
                    maxRuntimeFails = Integer.parseInt(String.valueOf(body.get("maxRuntimeFails")));
                } catch (Exception ignored) {
                    maxRuntimeFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minRuntimeSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minRuntimeSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "RUNTIME", "gap", "RuntimeEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                frameworks.put("runtimeBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("FALCO") && !failOn.contains("RUNTIME")
                        && !failOn.contains("CDR") ? "FALCO"
                        : (failOn.contains("CDR") && !failOn.contains("RUNTIME") ? "CDR" : "RUNTIME");
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "runtimeSensors=" + sensors + " below minRuntimeSensors=" + minSensors));
                }
                if (failed > maxRuntimeFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "runtimeFailed=" + failed + " above maxRuntimeFails=" + maxRuntimeFails));
                }
            }
        }

        if (failOn.contains("CI") || failOn.contains("DX") || failOn.contains("PIPELINE")
                || failOn.contains("ALL")) {
            CiDxEvidenceBoardService boardSvc = ciDxBoardProvider.getIfAvailable();
            int maxCiFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxCiFails") != null) {
                try {
                    maxCiFails = Integer.parseInt(String.valueOf(body.get("maxCiFails")));
                } catch (Exception ignored) {
                    maxCiFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minCiSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minCiSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "CI", "gap", "CiDxEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("stepCount", board.get("stepCount"));
                fw.put("wave", board.get("wave"));
                frameworks.put("ciDxBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("PIPELINE") && !failOn.contains("CI")
                        && !failOn.contains("DX") ? "PIPELINE"
                        : (failOn.contains("DX") && !failOn.contains("CI") ? "DX" : "CI");
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "ciSensors=" + sensors + " below minCiSensors=" + minSensors));
                }
                if (failed > maxCiFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "ciFailed=" + failed + " above maxCiFails=" + maxCiFails));
                }
            }
        }

        if (failOn.contains("DOC") || failOn.contains("PORTAL") || failOn.contains("AUTHORITY")
                || failOn.contains("TLPT") || failOn.contains("QES") || failOn.contains("AUDITOR")
                || failOn.contains("ENTITY") || failOn.contains("ALL")) {
            EuProductizationEvidenceBoardService boardSvc = productizationBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxProductizationFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxProductizationFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minProductizationSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minProductizationSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "DOC", "gap", "EuProductizationEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("overallPercent", board.get("overallPercent"));
                fw.put("wave", board.get("wave"));
                frameworks.put("euProductizationBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("TLPT") && !failOn.contains("DOC")
                        && !failOn.contains("PORTAL") && !failOn.contains("AUTHORITY") ? "TLPT"
                        : (failOn.contains("PORTAL") && !failOn.contains("DOC")
                        && !failOn.contains("AUTHORITY") ? "PORTAL"
                        : (failOn.contains("AUTHORITY") && !failOn.contains("DOC") ? "AUTHORITY" : "DOC"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "productizationSensors=" + sensors
                                    + " below minProductizationSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "productizationFailed=" + failed
                                    + " above maxProductizationFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("SCALE") || failOn.contains("BACKUP") || failOn.contains("HEALTH")
                || failOn.contains("EXPORT") || failOn.contains("DIGEST") || failOn.contains("NOTES")
                || failOn.contains("ALL")) {
            ScalePolishEvidenceBoardService boardSvc = scalePolishBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxScalePolishFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxScalePolishFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minScalePolishSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minScalePolishSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "SCALE", "gap", "ScalePolishEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                frameworks.put("scalePolishBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("BACKUP") && !failOn.contains("SCALE")
                        && !failOn.contains("HEALTH") && !failOn.contains("EXPORT") ? "BACKUP"
                        : (failOn.contains("HEALTH") && !failOn.contains("SCALE")
                        && !failOn.contains("EXPORT") ? "HEALTH"
                        : (failOn.contains("EXPORT") && !failOn.contains("SCALE") ? "EXPORT" : "SCALE"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "scalePolishSensors=" + sensors
                                    + " below minScalePolishSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "scalePolishFailed=" + failed
                                    + " above maxScalePolishFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("OPS") || failOn.contains("AIRGAP") || failOn.contains("ISOLATION")
                || failOn.contains("METRICS") || failOn.contains("ALL")) {
            OperatorEvidenceBoardService boardSvc = operatorBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxOperatorFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxOperatorFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minOperatorSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minOperatorSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "OPS", "gap", "OperatorEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                frameworks.put("operatorBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("AIRGAP") && !failOn.contains("OPS")
                        && !failOn.contains("ISOLATION") && !failOn.contains("METRICS") ? "AIRGAP"
                        : (failOn.contains("ISOLATION") && !failOn.contains("OPS")
                        && !failOn.contains("METRICS") ? "ISOLATION"
                        : (failOn.contains("METRICS") && !failOn.contains("OPS") ? "METRICS" : "OPS"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "operatorSensors=" + sensors + " below minOperatorSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "operatorFailed=" + failed + " above maxOperatorFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("CONNECTOR") || failOn.contains("RETENTION") || failOn.contains("RBAC")
                || failOn.contains("UPGRADE") || failOn.contains("ALL")) {
            IntegrationHealthEvidenceBoardService boardSvc = integrationHealthBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxIntegrationFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxIntegrationFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minIntegrationSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minIntegrationSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "CONNECTOR", "gap",
                        "IntegrationHealthEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                frameworks.put("integrationHealthBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("RETENTION") && !failOn.contains("CONNECTOR")
                        && !failOn.contains("RBAC") && !failOn.contains("UPGRADE") ? "RETENTION"
                        : (failOn.contains("RBAC") && !failOn.contains("CONNECTOR")
                        && !failOn.contains("UPGRADE") ? "RBAC"
                        : (failOn.contains("UPGRADE") && !failOn.contains("CONNECTOR") ? "UPGRADE" : "CONNECTOR"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "integrationSensors=" + sensors
                                    + " below minIntegrationSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "integrationFailed=" + failed
                                    + " above maxIntegrationFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("RESIDENCY") || failOn.contains("BOUNDARY") || failOn.contains("WEBHOOK")
                || failOn.contains("ASPM") || failOn.contains("ALL")) {
            SovereignTrustEvidenceBoardService boardSvc = sovereignTrustBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxSovereignFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxSovereignFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minSovereignSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minSovereignSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "RESIDENCY", "gap",
                        "SovereignTrustEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                frameworks.put("sovereignTrustBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("BOUNDARY") && !failOn.contains("RESIDENCY")
                        && !failOn.contains("WEBHOOK") && !failOn.contains("ASPM") ? "BOUNDARY"
                        : (failOn.contains("WEBHOOK") && !failOn.contains("RESIDENCY")
                        && !failOn.contains("ASPM") ? "WEBHOOK"
                        : (failOn.contains("ASPM") && !failOn.contains("RESIDENCY") ? "ASPM" : "RESIDENCY"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "sovereignSensors=" + sensors
                                    + " below minSovereignSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "sovereignFailed=" + failed
                                    + " above maxSovereignFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("ASSURANCE") || failOn.contains("COUNSEL") || failOn.contains("HANDOFF")
                || failOn.contains("TREND") || failOn.contains("ALL")) {
            ContinuousAssuranceEvidenceBoardService boardSvc = continuousAssuranceBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxAssuranceFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxAssuranceFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minAssuranceSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minAssuranceSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "ASSURANCE", "gap",
                        "ContinuousAssuranceEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                frameworks.put("continuousAssuranceBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("COUNSEL") && !failOn.contains("ASSURANCE")
                        && !failOn.contains("HANDOFF") && !failOn.contains("TREND") ? "COUNSEL"
                        : (failOn.contains("HANDOFF") && !failOn.contains("ASSURANCE")
                        && !failOn.contains("TREND") ? "HANDOFF"
                        : (failOn.contains("TREND") && !failOn.contains("ASSURANCE") ? "TREND" : "ASSURANCE"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "assuranceSensors=" + sensors
                                    + " below minAssuranceSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "assuranceFailed=" + failed
                                    + " above maxAssuranceFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("ART13") || failOn.contains("CVD") || failOn.contains("DOCSHELL")
                || failOn.contains("SUPPORT") || failOn.contains("ALL")) {
            CraManufacturerEvidenceBoardService boardSvc = craManufacturerBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxCraMfgFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxCraMfgFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minCraMfgSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minCraMfgSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "ART13", "gap",
                        "CraManufacturerEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                frameworks.put("craManufacturerBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("CVD") && !failOn.contains("ART13")
                        && !failOn.contains("DOCSHELL") && !failOn.contains("SUPPORT") ? "CVD"
                        : (failOn.contains("DOCSHELL") && !failOn.contains("ART13")
                        && !failOn.contains("SUPPORT") ? "DOCSHELL"
                        : (failOn.contains("SUPPORT") && !failOn.contains("ART13") ? "SUPPORT" : "ART13"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "craMfgSensors=" + sensors
                                    + " below minCraMfgSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "craMfgFailed=" + failed
                                    + " above maxCraMfgFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("ENH") || failOn.contains("ENHANCEMENT") || failOn.contains("BACKLOG")
                || failOn.contains("ALL")) {
            EnhancementBacklogEvidenceBoardService boardSvc = enhancementBacklogBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxEnhFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxEnhFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minEnhSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minEnhSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "ENH", "gap",
                        "EnhancementBacklogEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> boardBody = new LinkedHashMap<>();
                boardBody.put("dryRun", true);
                if (body != null && body.get("enhFrom") != null) boardBody.put("from", body.get("enhFrom"));
                if (body != null && body.get("enhTo") != null) boardBody.put("to", body.get("enhTo"));
                Map<String, Object> board = boardSvc.board(boardBody, tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                fw.put("from", board.get("from"));
                fw.put("to", board.get("to"));
                frameworks.put("enhancementBacklogBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", "ENH", "gap",
                            "enhSensors=" + sensors + " below minEnhSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", "ENH", "gap",
                            "enhFailed=" + failed + " above maxEnhFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("EVAL") || failOn.contains("BUYER") || failOn.contains("EVALBUYER")
                || failOn.contains("ALL")) {
            EnhancementEvalBuyerEvidenceBoardService boardSvc = enhancementEvalBuyerBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxEvalFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxEvalFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minEvalSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minEvalSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "EVAL", "gap",
                        "EnhancementEvalBuyerEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                fw.put("passed", board.get("passed"));
                frameworks.put("enhancementEvalBuyerBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", "EVAL", "gap",
                            "evalSensors=" + sensors + " below minEvalSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", "EVAL", "gap",
                            "evalFailed=" + failed + " above maxEvalFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("CLASSIF") || failOn.contains("ART23") || failOn.contains("CSIRT")
                || failOn.contains("XBORDER") || failOn.contains("ALL")) {
            Nis2EntityContinuityEvidenceBoardService boardSvc = nis2EntityContinuityBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxNis2EntityFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxNis2EntityFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minNis2EntitySensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minNis2EntitySensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "CLASSIF", "gap",
                        "Nis2EntityContinuityEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                fw.put("passed", board.get("passed"));
                frameworks.put("nis2EntityContinuityBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("ART23") && !failOn.contains("CLASSIF") ? "ART23"
                        : (failOn.contains("CSIRT") && !failOn.contains("CLASSIF") ? "CSIRT"
                        : (failOn.contains("XBORDER") && !failOn.contains("CLASSIF") ? "XBORDER" : "CLASSIF"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "nis2EntitySensors=" + sensors + " below minNis2EntitySensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "nis2EntityFailed=" + failed + " above maxNis2EntityFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("ICTREG") || failOn.contains("TPP") || failOn.contains("MAJOR")
                || failOn.contains("RESIL") || failOn.contains("ALL")) {
            DoraIctContinuityEvidenceBoardService boardSvc = doraIctContinuityBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxDoraIctFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxDoraIctFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minDoraIctSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minDoraIctSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "ICTREG", "gap",
                        "DoraIctContinuityEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                fw.put("passed", board.get("passed"));
                frameworks.put("doraIctContinuityBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("TPP") && !failOn.contains("ICTREG") ? "TPP"
                        : (failOn.contains("MAJOR") && !failOn.contains("ICTREG") ? "MAJOR"
                        : (failOn.contains("RESIL") && !failOn.contains("ICTREG") ? "RESIL" : "ICTREG"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "doraIctSensors=" + sensors + " below minDoraIctSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "doraIctFailed=" + failed + " above maxDoraIctFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("LOCALITY") || failOn.contains("SCHREMS") || failOn.contains("EGRESS")
                || failOn.contains("OFFFEED") || failOn.contains("ALL")) {
            SovereignContinuityEvidenceBoardService boardSvc = sovereignContinuityBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxSovereignFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxSovereignFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minSovereignSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minSovereignSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "LOCALITY", "gap",
                        "SovereignContinuityEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                fw.put("passed", board.get("passed"));
                frameworks.put("sovereignContinuityBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("SCHREMS") && !failOn.contains("LOCALITY") ? "SCHREMS"
                        : (failOn.contains("EGRESS") && !failOn.contains("LOCALITY") ? "EGRESS"
                        : (failOn.contains("OFFFEED") && !failOn.contains("LOCALITY") ? "OFFFEED" : "LOCALITY"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "sovereignSensors=" + sensors + " below minSovereignSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "sovereignFailed=" + failed + " above maxSovereignFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("TRIAGE") || failOn.contains("DEDUPE") || failOn.contains("OWNR")
                || failOn.contains("FSLA") || failOn.contains("ALL")) {
            AspmFindingLifecycleEvidenceBoardService boardSvc = aspmFindingLifecycleBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxAspmLifecycleFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxAspmLifecycleFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minAspmLifecycleSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minAspmLifecycleSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "TRIAGE", "gap",
                        "AspmFindingLifecycleEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                fw.put("passed", board.get("passed"));
                frameworks.put("aspmFindingLifecycleBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("DEDUPE") && !failOn.contains("TRIAGE") ? "DEDUPE"
                        : (failOn.contains("OWNR") && !failOn.contains("TRIAGE") ? "OWNR"
                        : (failOn.contains("FSLA") && !failOn.contains("TRIAGE") ? "FSLA" : "TRIAGE"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "aspmLifecycleSensors=" + sensors + " below minAspmLifecycleSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "aspmLifecycleFailed=" + failed + " above maxAspmLifecycleFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("BOMINV") || failOn.contains("VDR") || failOn.contains("CSAF")
                || failOn.contains("CELIC") || failOn.contains("ALL")) {
            SbomVexContinuityEvidenceBoardService boardSvc = sbomVexContinuityBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxSbomVexFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxSbomVexFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minSbomVexSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minSbomVexSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "BOMINV", "gap",
                        "SbomVexContinuityEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                fw.put("passed", board.get("passed"));
                frameworks.put("sbomVexContinuityBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("VDR") && !failOn.contains("BOMINV") ? "VDR"
                        : (failOn.contains("CSAF") && !failOn.contains("BOMINV") ? "CSAF"
                        : (failOn.contains("CELIC") && !failOn.contains("BOMINV") ? "CELIC" : "BOMINV"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "sbomVexSensors=" + sensors + " below minSbomVexSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "sbomVexFailed=" + failed + " above maxSbomVexFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("GUAC") || failOn.contains("BLAST") || failOn.contains("ALLSTAR")
                || failOn.contains("ZIZMOR") || failOn.contains("ALL")) {
            SupplyChainContinuityEvidenceBoardService boardSvc = supplyChainContinuityBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxSupplyFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxSupplyFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minSupplySensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minSupplySensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "GUAC", "gap",
                        "SupplyChainContinuityEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                fw.put("passed", board.get("passed"));
                frameworks.put("supplyChainContinuityBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("BLAST") && !failOn.contains("GUAC") ? "BLAST"
                        : (failOn.contains("ALLSTAR") && !failOn.contains("GUAC") ? "ALLSTAR"
                        : (failOn.contains("ZIZMOR") && !failOn.contains("GUAC") ? "ZIZMOR" : "GUAC"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "supplySensors=" + sensors + " below minSupplySensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "supplyFailed=" + failed + " above maxSupplyFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("SCOUT") || failOn.contains("STEAM") || failOn.contains("TOXIC")
                || failOn.contains("ADMITR") || failOn.contains("ALL")) {
            CspmKspmContinuityEvidenceBoardService boardSvc = cspmKspmContinuityBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxCspmKspmFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxCspmKspmFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minCspmKspmSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minCspmKspmSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "SCOUT", "gap",
                        "CspmKspmContinuityEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                fw.put("passed", board.get("passed"));
                frameworks.put("cspmKspmContinuityBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("STEAM") && !failOn.contains("SCOUT") ? "STEAM"
                        : (failOn.contains("TOXIC") && !failOn.contains("SCOUT") ? "TOXIC"
                        : (failOn.contains("ADMITR") && !failOn.contains("SCOUT") ? "ADMITR" : "SCOUT"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "cspmKspmSensors=" + sensors + " below minCspmKspmSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "cspmKspmFailed=" + failed + " above maxCspmKspmFails=" + maxFails));
                }
            }
        }

        if (failOn.contains("WAZUH") || failOn.contains("OSQUERY") || failOn.contains("ATTCK")
                || failOn.contains("DRIFT") || failOn.contains("ALL")) {
            RuntimeCdrContinuityEvidenceBoardService boardSvc = runtimeCdrContinuityBoardProvider.getIfAvailable();
            int maxFails = Integer.MAX_VALUE;
            int minSensors = 1;
            if (body != null && body.get("maxRuntimeCdrFails") != null) {
                try {
                    maxFails = Integer.parseInt(String.valueOf(body.get("maxRuntimeCdrFails")));
                } catch (Exception ignored) {
                    maxFails = Integer.MAX_VALUE;
                }
            }
            if (body != null && body.get("minRuntimeCdrSensors") != null) {
                try {
                    minSensors = Integer.parseInt(String.valueOf(body.get("minRuntimeCdrSensors")));
                } catch (Exception ignored) {
                    minSensors = 1;
                }
            }
            if (boardSvc == null) {
                gaps.add(Map.of("framework", "WAZUH", "gap",
                        "RuntimeCdrContinuityEvidenceBoardService unavailable"));
            } else {
                Map<String, Object> board = boardSvc.board(Map.of("dryRun", true), tenantId, actor);
                Map<String, Object> fw = new LinkedHashMap<>();
                fw.put("sensorCount", board.get("sensorCount"));
                fw.put("totalFailed", board.get("totalFailed"));
                fw.put("wave", board.get("wave"));
                fw.put("passed", board.get("passed"));
                frameworks.put("runtimeCdrContinuityBoard", fw);
                int sensors = intVal(board.get("sensorCount"));
                int failed = intVal(board.get("totalFailed"));
                String framework = failOn.contains("OSQUERY") && !failOn.contains("WAZUH") ? "OSQUERY"
                        : (failOn.contains("ATTCK") && !failOn.contains("WAZUH") ? "ATTCK"
                        : (failOn.contains("DRIFT") && !failOn.contains("WAZUH") ? "DRIFT" : "WAZUH"));
                if (sensors < minSensors) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "runtimeCdrSensors=" + sensors + " below minRuntimeCdrSensors=" + minSensors));
                }
                if (failed > maxFails) {
                    gaps.add(Map.of("framework", framework, "gap",
                            "runtimeCdrFailed=" + failed + " above maxRuntimeCdrFails=" + maxFails));
                }
            }
        }

        boolean passed = gaps.size() <= maxGaps;

        if (!dryRun) {
            auditService.record("EU_EVIDENCE_GAP_GATE", actor, "EuEvidenceGapGate", null,
                    "passed=" + passed + " gaps=" + gaps.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("passed", passed);
        out.put("gapCount", gaps.size());
        out.put("maxGaps", maxGaps);
        out.put("failOn", failOn);
        out.put("gaps", gaps);
        out.put("frameworks", frameworks);
        out.put("wave", 530);
        out.put("cue", CUE);
        return out;
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (Exception e) {
            return 0;
        }
    }
}
