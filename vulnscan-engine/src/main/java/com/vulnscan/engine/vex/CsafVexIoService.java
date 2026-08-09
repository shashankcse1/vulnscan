package com.vulnscan.engine.vex;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 352 — CSAF VEX profile I/O lite (import + export cues).
 * In-memory last import; seeds OpenVEX catalog on apply — not CSAF provider network / not OpenVEX Hub.
 */
@Service
public class CsafVexIoService {

    public static final String CUE =
            "CSAF VEX I/O lite — import/export VEX-profile cues; not CSAF provider network / not OpenVEX Hub";

    private final OpenVexCatalogSyncService catalogSync;
    private final OpenVexService openVexService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final ConcurrentHashMap<String, Map<String, Object>> lastImports = new ConcurrentHashMap<>();

    public CsafVexIoService(OpenVexCatalogSyncService catalogSync,
                            OpenVexService openVexService,
                            AuditService auditService) {
        this.catalogSync = catalogSync;
        this.openVexService = openVexService;
        this.auditService = auditService;
    }

    public Map<String, Object> importCsafVex(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Object docObj = body == null ? null : body.get("document");
        String raw = body == null || body.get("rawJson") == null ? null
                : String.valueOf(body.get("rawJson"));
        if (docObj == null && (raw == null || raw.isBlank())) {
            throw new IllegalArgumentException("document or rawJson is required");
        }

        List<Map<String, Object>> statements = new ArrayList<>();
        String title = "csaf-vex-import";
        try {
            JsonNode root = docObj != null
                    ? mapper.valueToTree(docObj)
                    : mapper.readTree(raw);
            if (root.has("document")) {
                JsonNode d = root.get("document");
                if (d.hasNonNull("title")) title = d.get("title").asText();
                String category = d.path("category").asText("").toLowerCase(Locale.ROOT);
                if (!category.isEmpty() && !category.contains("vex") && !category.contains("csaf")) {
                    // still accept — lite importer
                }
            }
            JsonNode vulns = root.has("vulnerabilities") ? root.get("vulnerabilities") : null;
            if (vulns != null && vulns.isArray()) {
                for (JsonNode v : vulns) {
                    Map<String, Object> st = new LinkedHashMap<>();
                    st.put("vulnerability", v.path("cve").asText(v.path("title").asText("UNKNOWN")));
                    String status = "under_investigation";
                    if (v.has("product_status")) {
                        JsonNode ps = v.get("product_status");
                        if (ps.has("known_not_affected") && ps.get("known_not_affected").isArray()
                                && !ps.get("known_not_affected").isEmpty()) {
                            status = "not_affected";
                        } else if (ps.has("known_affected") && ps.get("known_affected").isArray()
                                && !ps.get("known_affected").isEmpty()) {
                            status = "affected";
                        } else if (ps.has("fixed") && ps.get("fixed").isArray()
                                && !ps.get("fixed").isEmpty()) {
                            status = "fixed";
                        }
                    }
                    st.put("status", status);
                    st.put("justification", v.path("flags").isArray() && !v.path("flags").isEmpty()
                            ? v.path("flags").get(0).path("label").asText("component_not_present")
                            : "vulnerable_code_not_in_execute_path");
                    statements.add(st);
                    if (statements.size() >= 100) break;
                }
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid CSAF VEX JSON: " + e.getMessage());
        }

        Map<String, Object> catalogSyncResult = null;
        if (!dryRun) {
            catalogSync.syncDocuments(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncStatements(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSyncResult = Map.of("seeded", true);
            String key = title + ":" + Instant.now().toEpochMilli();
            Map<String, Object> stored = new LinkedHashMap<>();
            stored.put("title", title);
            stored.put("statementCount", statements.size());
            stored.put("importedAt", Instant.now().toString());
            stored.put("statements", statements);
            lastImports.put(key, stored);
            auditService.record("CSAF_VEX_IMPORT", actor, "CsafVexIo", title,
                    "statements=" + statements.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("title", title);
        out.put("statementCount", statements.size());
        out.put("statements", statements);
        out.put("catalogSync", catalogSyncResult);
        out.put("wave", 352);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art20"));
        return out;
    }

    public Map<String, Object> exportCsafVex(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> summary = catalogSync.summary(tenantId);
        String openVexPreview = null;
        try {
            openVexPreview = openVexService.exportOpenVex();
            if (openVexPreview != null && openVexPreview.length() > 800) {
                openVexPreview = openVexPreview.substring(0, 800) + "…";
            }
        } catch (Exception ignored) {
        }

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("document", Map.of(
                "category", "csaf_vex",
                "csaf_version", "2.0",
                "title", "VulnScan CSAF VEX export lite",
                "publisher", Map.of("name", "VulnScan", "category", "vendor")));
        document.put("product_tree", Map.of("cue", "product tree from OpenVEX catalog — lite"));
        document.put("vulnerabilities", List.of());
        document.put("openVexStatementCount", summary.get("statements"));
        document.put("openVexByStatus", summary.get("byStatus"));
        document.put("exportedAt", Instant.now().toString());

        if (!dryRun) {
            auditService.record("CSAF_VEX_EXPORT", actor, "CsafVexIo", "export",
                    "statements=" + summary.get("statements"), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("document", document);
        out.put("openVexPreview", openVexPreview);
        out.put("catalogSummary", summary);
        out.put("wave", 352);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art20"));
        return out;
    }

    public Map<String, Object> recentImports(int limit) {
        int lim = Math.max(1, Math.min(limit, 50));
        List<Map<String, Object>> items = new ArrayList<>(lastImports.values());
        items.sort((a, b) -> String.valueOf(b.get("importedAt")).compareTo(String.valueOf(a.get("importedAt"))));
        if (items.size() > lim) items = items.subList(0, lim);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 352);
        out.put("cue", CUE);
        return out;
    }
}
