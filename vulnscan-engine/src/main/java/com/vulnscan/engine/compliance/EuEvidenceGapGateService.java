package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.ci.SarifMergeBoardService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 306/318/332 — CI gate that fails on CRA/NIS2 evidence gaps + optional SARIF EU tags + Art.20/SCA.
 * HTTP 200 + passed:false for jq-based CI; not SOAR / not notified-body.
 */
@Service
public class EuEvidenceGapGateService {

    public static final String CUE =
            "EU evidence gap CI gate lite — fails builds on CRA/NIS2 readiness gaps + optional SARIF tags + Art.20/SCA; not SOAR / not notified-body";

    private final ObjectProvider<CraNis2EvidenceService> craNis2Provider;
    private final ObjectProvider<EuArticleTraceabilityService> articleProvider;
    private final ObjectProvider<EuCounselPackService> counselProvider;
    private final ObjectProvider<SarifMergeBoardService> sarifMergeProvider;
    private final AuditService auditService;

    public EuEvidenceGapGateService(ObjectProvider<CraNis2EvidenceService> craNis2Provider,
                                    ObjectProvider<EuArticleTraceabilityService> articleProvider,
                                    ObjectProvider<EuCounselPackService> counselProvider,
                                    ObjectProvider<SarifMergeBoardService> sarifMergeProvider,
                                    AuditService auditService) {
        this.craNis2Provider = craNis2Provider;
        this.articleProvider = articleProvider;
        this.counselProvider = counselProvider;
        this.sarifMergeProvider = sarifMergeProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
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
        out.put("wave", 332);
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
