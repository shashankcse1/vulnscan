package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 498 — Article↔counsel bridge lite.
 * Traceability→counsel narrative cues — not law-firm DMS.
 */
@Service
public class ArticleCounselBridgeService {

    public static final String CUE =
            "Article counsel bridge lite — Art.↔counsel narrative cues; not law-firm DMS";

    private final AuditService auditService;

    public ArticleCounselBridgeService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> bridge(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> links = new ArrayList<>();
        links.add(link("art13", true, "Art.13 essential requirements → counsel cue"));
        links.add(link("art20", true, "Art.20 SBOM → counsel cue"));
        links.add(link("art21", true, "Art.21 vulnerability handling → counsel cue"));
        links.add(link("art23", true, "Art.23 reporting → counsel cue"));
        links.add(link("gap-brief", true, "counsel gap-brief join cue"));

        int failed = 0;
        for (Map<String, Object> l : links) {
            if (!Boolean.TRUE.equals(l.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("ARTICLE_COUNSEL_BRIDGE", actor, "ArticleCounselBridge", "bridge",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("linkCount", links.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("links", links);
        out.put("wave", 498);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> link(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
