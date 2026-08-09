package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 427 — MSSP PDF white-label lite.
 * Branding cues for counsel/auditor PDF export — not full MSSP SaaS / not TDE multi-tenant product.
 */
@Service
public class MsspWhiteLabelPdfService {

    public static final String CUE =
            "MSSP PDF white-label lite — brand/header cues; not MSSP SaaS / not TDE multi-tenant";

    private final AuditService auditService;

    public MsspWhiteLabelPdfService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> preview(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String brand = body != null && body.get("brandName") != null
                ? String.valueOf(body.get("brandName")) : "Partner MSSP Lab";
        String accent = body != null && body.get("accentColor") != null
                ? String.valueOf(body.get("accentColor")) : "#1B4D3E";
        String footer = body != null && body.get("footer") != null
                ? String.valueOf(body.get("footer")) : "Confidential — lab white-label cue";

        List<Map<String, Object>> pages = new ArrayList<>();
        pages.add(page(1, "Cover", brand + " — EU evidence summary"));
        pages.add(page(2, "Completeness", "CRA / NIS2 / DORA score cards"));
        pages.add(page(3, "Gaps", "Honest gaps + next actions"));
        pages.add(page(4, "Appendix", "Article-trace excerpt"));

        Map<String, Object> brandKit = new LinkedHashMap<>();
        brandKit.put("brandName", brand);
        brandKit.put("accentColor", accent);
        brandKit.put("footer", footer);
        brandKit.put("logoCue", "data:image/svg+xml;stub");
        brandKit.put("hideVulnscanMark", body != null
                && Boolean.parseBoolean(String.valueOf(body.getOrDefault("hideVulnscanMark", false))));

        if (!dryRun) {
            auditService.record("MSSP_WHITELABEL_PDF", actor, "MsspWhiteLabelPdf", brand,
                    "pages=" + pages.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("format", "pdf-cue");
        out.put("pageCount", pages.size());
        out.put("pages", pages);
        out.put("brandKit", brandKit);
        out.put("wave", 427);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> export(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> preview = preview(body, tenantId, actor);
        Map<String, Object> out = new LinkedHashMap<>(preview);
        out.put("exportStatus", Boolean.TRUE.equals(preview.get("dryRun")) ? "PREVIEW_ONLY" : "MANIFEST_WRITTEN_CUE");
        out.put("mediaType", "application/pdf");
        out.put("bytesCue", 0);
        return out;
    }

    private static Map<String, Object> page(int n, String title, String summary) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("page", n);
        m.put("title", title);
        m.put("summary", summary);
        return m;
    }
}
