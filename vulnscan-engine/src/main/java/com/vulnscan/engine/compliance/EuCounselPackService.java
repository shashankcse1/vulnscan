package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.engine.ci.SarifMergeBoardService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 183/287/309 — counsel-ready language pack lite with DE/FR/NL i18n + SARIF merge gaps.
 * File-based, versioned plain-language summaries of CRA/NIS2/DORA articles for briefing outside counsel.
 * DISCLAIMER: not legal advice.
 */
@Service
public class EuCounselPackService {

    public static final String CUE =
            "Counsel-ready language pack lite — not legal advice";
    public static final int WAVE = 183;
    public static final int I18N_WAVE = 287;
    public static final int GAP_BRIEF_WAVE = 282;
    private static final String BASE_PATH = "policies/eu-counsel/";
    private static final Set<String> SUPPORTED_LANGS = Set.of("en", "de", "fr", "nl");

    private final ObjectProvider<EuArticleTraceabilityService> articleTraceabilityServiceProvider;
    private final ObjectProvider<SarifMergeBoardService> sarifMergeProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public EuCounselPackService(ObjectProvider<EuArticleTraceabilityService> articleTraceabilityServiceProvider,
                                ObjectProvider<SarifMergeBoardService> sarifMergeProvider) {
        this.articleTraceabilityServiceProvider = articleTraceabilityServiceProvider;
        this.sarifMergeProvider = sarifMergeProvider;
    }

    public Map<String, Object> pack(UUID tenantId) {
        return pack(tenantId, "en");
    }

    public Map<String, Object> pack(UUID tenantId, String lang) {
        String normalized = normalizeLang(lang);
        Map<String, Object> manifest = loadManifest();
        String disclaimer = loadDisclaimer(normalized);

        Map<String, String> scoreByCode = articleScoresByCode(tenantId);

        List<Map<String, Object>> articles = new ArrayList<>();
        Object articlesNode = manifest.get("articles");
        if (articlesNode instanceof List<?> list) {
            for (Object o : list) {
                if (!(o instanceof Map<?, ?> m)) continue;
                String code = String.valueOf(m.get("code"));
                String framework = String.valueOf(m.get("framework"));
                String file = String.valueOf(m.get("file"));
                Map<String, Object> a = new LinkedHashMap<>();
                a.put("code", code);
                a.put("framework", framework);
                a.put("file", file);
                a.put("content", loadArticleText(file, normalized));
                if (scoreByCode.containsKey(code)) {
                    a.put("liveEvidenceStatus", scoreByCode.get(code));
                }
                articles.add(a);
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("version", manifest.getOrDefault("version", "v1"));
        out.put("lang", normalized);
        out.put("availableLanguages", List.of("en", "de", "fr", "nl"));
        out.put("disclaimer", "not legal advice");
        out.put("disclaimerText", disclaimer);
        out.put("articleCount", articles.size());
        out.put("articles", articles);
        out.put("wave", I18N_WAVE);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> export(UUID tenantId) {
        return export(tenantId, "en");
    }

    public Map<String, Object> export(UUID tenantId, String lang) {
        Map<String, Object> pack = pack(tenantId, lang);

        Map<String, Object> boardPack = new LinkedHashMap<>();
        boardPack.put("format", "EU_COUNSEL_PACK_EXPORT");
        boardPack.put("wave", I18N_WAVE);
        boardPack.put("generatedAt", Instant.now().toString());
        boardPack.put("tenantId", tenantId == null ? null : tenantId.toString());
        boardPack.put("lang", pack.get("lang"));
        boardPack.put("version", pack.get("version"));
        boardPack.put("disclaimer", pack.get("disclaimer"));
        boardPack.put("disclaimerText", pack.get("disclaimerText"));
        boardPack.put("articles", pack.get("articles"));
        boardPack.put("cue", CUE);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "READY");
        out.put("export", boardPack);
        out.put("wave", I18N_WAVE);
        out.put("cue", CUE);
        return out;
    }

    /** Wave 282/287 — counsel gap-brief memo for articles with live evidence gaps. DISCLAIMER: not legal advice. */
    public Map<String, Object> gapBrief(UUID tenantId) {
        return gapBrief(tenantId, "en");
    }

    public Map<String, Object> gapBrief(UUID tenantId, String lang) {
        String normalized = normalizeLang(lang);
        Map<String, Object> fullPack = pack(tenantId, normalized);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> allArticles = fullPack.get("articles") instanceof List<?> list
                ? (List<Map<String, Object>>) (List<?>) list : List.of();

        List<Map<String, Object>> gaps = new ArrayList<>();
        StringBuilder memo = new StringBuilder();
        memo.append("# EU Counsel Gap Brief (Wave 282/287)\n\n");
        memo.append("> **Disclaimer:** not legal advice. Operator briefing memo only.\n\n");
        if (!"en".equals(normalized)) {
            memo.append("**Language:** ").append(normalized).append("\n\n");
        }

        for (Map<String, Object> article : allArticles) {
            if (!article.containsKey("liveEvidenceStatus")) continue;
            String status = article.get("liveEvidenceStatus") == null
                    ? null : String.valueOf(article.get("liveEvidenceStatus"));
            if (!isEvidenceGap(status)) continue;

            String code = String.valueOf(article.get("code"));
            String framework = String.valueOf(article.get("framework"));
            Map<String, Object> gap = new LinkedHashMap<>();
            gap.put("code", code);
            gap.put("framework", framework);
            gap.put("liveEvidenceStatus", status == null ? "MISSING" : status);
            gap.put("file", article.get("file"));
            gaps.add(gap);

            memo.append("## ").append(code).append(" (").append(framework).append(")\n");
            memo.append("- Live evidence status: **").append(status == null ? "MISSING" : status).append("**\n");
            memo.append("- Counsel article stub: `").append(article.get("file")).append("`\n\n");
        }

        if (gaps.isEmpty()) {
            memo.append("No live evidence gaps detected for manifest articles with traceability scores.\n");
        } else {
            memo.append("---\n");
            memo.append("**Gap count:** ").append(gaps.size())
                    .append(" — review with qualified counsel before external submission.\n");
        }

        Map<String, Object> sarifMergeGaps = Map.of();
        SarifMergeBoardService sarif = sarifMergeProvider.getIfAvailable();
        if (sarif != null) {
            try {
                Map<String, Object> excerpt = sarif.excerpt(tenantId);
                sarifMergeGaps = excerpt;
                Object tagged = excerpt.get("taggedCount");
                if (tagged instanceof Number n && n.intValue() > 0) {
                    memo.append("\n## SARIF merge EU article tags (Wave 309)\n");
                    memo.append("- Tagged findings: **").append(n.intValue()).append("**\n");
                    memo.append("- By article: `").append(excerpt.get("byArticle")).append("`\n");
                    memo.append("- Not outside-counsel work product — operator briefing only.\n");
                }
            } catch (Exception ignored) {
                // best-effort
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("lang", normalized);
        out.put("disclaimer", "not legal advice");
        out.put("gapCount", gaps.size());
        out.put("gaps", gaps);
        out.put("sarifMergeGaps", sarifMergeGaps);
        out.put("memoMarkdown", memo.toString());
        out.put("wave", GAP_BRIEF_WAVE);
        out.put("cue", CUE);
        return out;
    }

    public static String normalizeLang(String lang) {
        if (lang == null || lang.isBlank()) return "en";
        String n = lang.trim().toLowerCase(Locale.ROOT);
        if (n.length() > 2) n = n.substring(0, 2);
        return SUPPORTED_LANGS.contains(n) ? n : "en";
    }

    private static boolean isEvidenceGap(String status) {
        if (status == null || status.isBlank()) return true;
        String u = status.trim().toUpperCase(Locale.ROOT);
        if ("PRESENT".equals(u) || "READY".equals(u) || "PASS".equals(u)) return false;
        if (u.contains("GAP") || u.contains("UNSIGNED") || u.contains("MISSING")) return true;
        return true;
    }

    private Map<String, String> articleScoresByCode(UUID tenantId) {
        EuArticleTraceabilityService svc = articleTraceabilityServiceProvider.getIfAvailable();
        Map<String, String> out = new LinkedHashMap<>();
        if (svc == null) return out;
        try {
            Map<String, Object> readiness = svc.readiness(tenantId);
            Object scores = readiness.get("articleScores");
            if (scores instanceof List<?> list) {
                for (Object o : list) {
                    if (o instanceof Map<?, ?> m) {
                        String code = String.valueOf(m.get("code"));
                        String status = String.valueOf(m.get("status"));
                        out.put(code, status);
                    }
                }
            }
        } catch (Exception ignored) {
            // article traceability not seeded yet — counsel pack still serves static content
        }
        return out;
    }

    private String loadDisclaimer(String lang) {
        if (!"en".equals(lang)) {
            String localized = loadText(BASE_PATH + "locales/" + lang + "/disclaimer.md");
            if (localized != null) {
                String en = loadText(BASE_PATH + "disclaimer.md");
                return localized + "\n\n" + (en == null ? "" : en);
            }
        }
        String en = loadText(BASE_PATH + "disclaimer.md");
        return en == null ? "not legal advice" : en;
    }

    private String loadArticleText(String file, String lang) {
        if (!"en".equals(lang)) {
            String localized = loadText(BASE_PATH + "locales/" + lang + "/" + file);
            if (localized != null) return localized;
        }
        return loadText(BASE_PATH + file);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> loadManifest() {
        try (InputStream in = new ClassPathResource(BASE_PATH + "counsel-pack.json").getInputStream()) {
            JsonNode node = mapper.readTree(in);
            return mapper.convertValue(node, Map.class);
        } catch (Exception e) {
            Map<String, Object> fallback = new LinkedHashMap<>();
            fallback.put("version", "v1");
            fallback.put("articles", List.of());
            return fallback;
        }
    }

    private String loadText(String classpath) {
        try (InputStream in = new ClassPathResource(classpath).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }
}
