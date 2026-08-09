package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 492 — Counsel handoff pack lite.
 * Counsel gap-brief/handoff cues — not law-firm DMS / not eIDAS.
 */
@Service
public class CounselHandoffPackService {

    public static final String CUE =
            "Counsel handoff pack lite — gap-brief/handoff cues; not law-firm DMS / not eIDAS";

    private final AuditService auditService;

    public CounselHandoffPackService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> generate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> sections = new ArrayList<>();
        sections.add(sec("gap-brief", true, "counsel gap-brief section cue"));
        sections.add(sec("article-map", true, "Art.13/20/21/23 map cue"));
        sections.add(sec("evidence-index", true, "evidence capsule index cue"));
        sections.add(sec("open-questions", true, "open legal questions list cue"));
        sections.add(sec("locale", true, "DE/FR/NL counsel locale cue"));

        int failed = 0;
        for (Map<String, Object> s : sections) {
            if (!Boolean.TRUE.equals(s.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("COUNSEL_HANDOFF_PACK", actor, "CounselHandoff", "generate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sectionCount", sections.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("sections", sections);
        out.put("wave", 492);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> sec(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
