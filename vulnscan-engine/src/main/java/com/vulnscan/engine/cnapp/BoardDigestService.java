package com.vulnscan.engine.cnapp;

import com.vulnscan.engine.sla.FindingSlaService;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 13 — board HTML digest; Wave 20 — native PDF (minimal text PDF, no external deps).
 * Honest scope: executive rollup over daily digest — not a commercial GRC board product.
 */
@Service
public class BoardDigestService {

    private final DailyDigestService dailyDigestService;
    private final FindingSlaService findingSlaService;
    private final PostureScoreService postureScoreService;

    public BoardDigestService(DailyDigestService dailyDigestService,
                              FindingSlaService findingSlaService,
                              PostureScoreService postureScoreService) {
        this.dailyDigestService = dailyDigestService;
        this.findingSlaService = findingSlaService;
        this.postureScoreService = postureScoreService;
    }

    public Map<String, Object> boardJson(UUID tenantId) {
        Map<String, Object> digest = dailyDigestService.daily(tenantId);
        Map<String, Object> sla = findingSlaService.dashboard();
        Map<String, Object> score = postureScoreService.score(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("digest", digest);
        Map<String, Object> slaOut = new LinkedHashMap<>();
        slaOut.put("overdue", sla.getOrDefault("overdue", 0));
        slaOut.put("dueSoon7d", sla.getOrDefault("dueSoon7d", 0));
        slaOut.put("openSampled", sla.getOrDefault("openSampled", 0));
        out.put("sla", slaOut);
        out.put("postureScore", score.get("score"));
        out.put("grade", score.get("grade"));
        out.put("subject", digest.get("subject"));
        out.put("date", digest.get("date"));
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Board digest JSON — HTML + native PDF available; not a commercial GRC board product");
        return out;
    }

    public byte[] boardHtml(UUID tenantId) {
        Map<String, Object> board = boardJson(tenantId);
        @SuppressWarnings("unchecked")
        Map<String, Object> digest = (Map<String, Object>) board.getOrDefault("digest", Map.of());
        @SuppressWarnings("unchecked")
        Map<String, Object> sla = (Map<String, Object>) board.getOrDefault("sla", Map.of());
        List<?> headlines = digest.get("headlines") instanceof List<?> list ? list : List.of();
        List<?> actions = digest.get("actions") instanceof List<?> list ? list : List.of();

        StringBuilder html = new StringBuilder();
        html.append("<!DOCTYPE html><html><head><meta charset=\"utf-8\"/>");
        html.append("<title>").append(esc(String.valueOf(board.getOrDefault("subject", "VulnScan board digest"))))
                .append("</title>");
        html.append("<style>");
        html.append("body{font-family:Georgia,serif;margin:2rem;color:#1a1a1a;background:#f7f5f0}");
        html.append("h1{font-size:1.6rem;margin:0 0 .25rem} .meta{color:#555;margin-bottom:1.5rem}");
        html.append(".cards{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0}");
        html.append(".card{background:#fff;border:1px solid #ddd;padding:1rem 1.25rem;min-width:8rem}");
        html.append(".card b{display:block;font-size:1.4rem}");
        html.append("ul{line-height:1.5} .cue{color:#666;font-size:.85rem;margin-top:2rem}");
        html.append("</style></head><body>");
        html.append("<h1>").append(esc(String.valueOf(board.getOrDefault("subject", "Board digest")))).append("</h1>");
        html.append("<p class=\"meta\">").append(esc(String.valueOf(board.getOrDefault("date", ""))))
                .append(" · Grade ").append(esc(String.valueOf(board.getOrDefault("grade", "—"))))
                .append(" · Score ").append(esc(String.valueOf(board.getOrDefault("postureScore", "—"))))
                .append("</p>");
        html.append("<div class=\"cards\">");
        html.append("<div class=\"card\">Overdue SLA<b>").append(esc(String.valueOf(sla.getOrDefault("overdue", "—")))).append("</b></div>");
        html.append("<div class=\"card\">Due 7d<b>").append(esc(String.valueOf(sla.getOrDefault("dueSoon7d", "—")))).append("</b></div>");
        html.append("<div class=\"card\">Open sample<b>").append(esc(String.valueOf(sla.getOrDefault("openSampled", "—")))).append("</b></div>");
        html.append("</div>");
        html.append("<h2>Headlines</h2><ul>");
        for (Object h : headlines) {
            if (h instanceof Map<?, ?> m) {
                Object area = m.get("area") != null ? m.get("area") : m.get("kind");
                html.append("<li><strong>").append(esc(String.valueOf(area))).append("</strong> — ")
                        .append(esc(String.valueOf(m.get("text")))).append("</li>");
            } else {
                html.append("<li>").append(esc(String.valueOf(h))).append("</li>");
            }
        }
        html.append("</ul><h2>Actions</h2><ol>");
        for (Object a : actions) {
            html.append("<li>").append(esc(String.valueOf(a))).append("</li>");
        }
        html.append("</ol>");
        html.append("<p class=\"cue\">").append(esc(String.valueOf(board.get("cue")))).append("</p>");
        html.append("</body></html>");
        return html.toString().getBytes(StandardCharsets.UTF_8);
    }

    /** Wave 20 — native single-page PDF (Helvetica text; no OpenPDF/iText dependency). */
    public byte[] boardPdf(UUID tenantId) {
        Map<String, Object> board = boardJson(tenantId);
        @SuppressWarnings("unchecked")
        Map<String, Object> digest = (Map<String, Object>) board.getOrDefault("digest", Map.of());
        @SuppressWarnings("unchecked")
        Map<String, Object> sla = (Map<String, Object>) board.getOrDefault("sla", Map.of());
        List<?> headlines = digest.get("headlines") instanceof List<?> list ? list : List.of();
        List<?> actions = digest.get("actions") instanceof List<?> list ? list : List.of();

        List<String> lines = new java.util.ArrayList<>();
        lines.add(String.valueOf(board.getOrDefault("subject", "VulnScan board digest")));
        lines.add(board.getOrDefault("date", "") + "  Grade " + board.getOrDefault("grade", "—")
                + "  Score " + board.getOrDefault("postureScore", "—"));
        lines.add("");
        lines.add("SLA  overdue=" + sla.getOrDefault("overdue", 0)
                + "  dueSoon7d=" + sla.getOrDefault("dueSoon7d", 0)
                + "  openSampled=" + sla.getOrDefault("openSampled", 0));
        lines.add("");
        lines.add("Headlines");
        for (Object h : headlines) {
            if (h instanceof Map<?, ?> m) {
                Object area = m.get("area") != null ? m.get("area") : m.get("kind");
                lines.add("- " + area + ": " + m.get("text"));
            } else {
                lines.add("- " + h);
            }
        }
        lines.add("");
        lines.add("Actions");
        int i = 1;
        for (Object a : actions) {
            lines.add(i++ + ". " + a);
        }
        lines.add("");
        lines.add("Cue: native PDF board digest — control-plane rollup, not GRC SaaS");
        return SimplePdfWriter.fromLines(lines);
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}
