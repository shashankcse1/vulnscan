package com.vulnscan.engine.external;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 371 — Chainguard → CRA Art.13 recommendation board.
 * Minimal-base / distroless cues from Chainguard catalog — not Chainguard Enforce SaaS.
 */
@Service
public class ChainguardArt13BoardService {

    public static final String CUE =
            "Chainguard→Art.13 board lite — minimal-base recommendations; not Chainguard Enforce SaaS";

    private final ChainguardCatalogSyncService catalogSync;
    private final AuditService auditService;

    public ChainguardArt13BoardService(ChainguardCatalogSyncService catalogSync, AuditService auditService) {
        this.catalogSync = catalogSync;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        if (forceSeed) {
            catalogSync.syncCatalogs(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncImages(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }

        List<String> bases = List.of("ubuntu", "debian", "alpine", "node", "python", "golang", "nginx");
        if (body != null && body.get("bases") instanceof List<?> list && !list.isEmpty()) {
            List<String> custom = new ArrayList<>();
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) custom.add(String.valueOf(o).trim());
            }
            if (!custom.isEmpty()) bases = custom;
        }

        List<Map<String, Object>> recommendations = new ArrayList<>();
        for (String base : bases) {
            Map<String, Object> lookup = catalogSync.lookup(base, null);
            String hint = catalogSync.suggestRemediationHint(base);
            boolean found = Boolean.TRUE.equals(lookup.get("found"));
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("baseImage", base);
            row.put("found", found);
            row.put("recommendation", hint != null ? hint
                    : "No Chainguard minimal-base match for " + base
                    + " — sync catalog or pick a known base (advisory only)");
            row.put("designTags", List.of("CRA-Art13", "secure-by-design", "minimal-base"));
            row.put("article", "CRA Art.13");
            if (lookup.get("items") instanceof List<?> items && !items.isEmpty()) {
                row.put("catalogHit", items.get(0));
            }
            recommendations.add(row);
        }

        if (!dryRun) {
            auditService.record("CHAINGUARD_ART13_BOARD", actor, "ChainguardArt13", "board",
                    "recs=" + recommendations.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("count", recommendations.size());
        out.put("recommendations", recommendations);
        out.put("euArticleTags", List.of("CRA-Art13"));
        out.put("wave", 371);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> designTagsFromChainguard(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> board = board(body == null ? Map.of("dryRun", true, "forceSeed", true) : body,
                tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> recs = board.get("recommendations") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        List<Map<String, Object>> tagged = new ArrayList<>();
        for (Map<String, Object> r : recs) {
            Map<String, Object> t = new LinkedHashMap<>(r);
            t.put("designTags", List.of("CRA-Art13", "secure-by-design"));
            tagged.add(t);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("taggedFindings", tagged);
        out.put("count", tagged.size());
        out.put("board", board);
        out.put("wave", 371);
        out.put("cue", CUE);
        return out;
    }
}
