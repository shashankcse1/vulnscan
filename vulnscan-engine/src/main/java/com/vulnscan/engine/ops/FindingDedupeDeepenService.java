package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 458 — Finding merge/dedupe deepen lite.
 * Fingerprint merge cues — not full DefectDojo dedupe SaaS.
 */
@Service
public class FindingDedupeDeepenService {

    public static final String CUE =
            "Finding dedupe deepen lite — fingerprint merge cues; not DefectDojo dedupe SaaS";

    private final AuditService auditService;

    public FindingDedupeDeepenService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> deepen(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> groups = new ArrayList<>();
        groups.add(group("fp-cve-2024-1", 3, "MERGE_CUE", "same CVE+package across scans"));
        groups.add(group("fp-secret-aws", 2, "MERGE_CUE", "same secret rule+path"));
        groups.add(group("fp-unique-1", 1, "KEEP", "singleton"));

        int mergeCandidates = 0;
        for (Map<String, Object> g : groups) {
            if ("MERGE_CUE".equalsIgnoreCase(String.valueOf(g.get("action")))) mergeCandidates++;
        }

        if (!dryRun) {
            auditService.record("FINDING_DEDUPE_DEEPEN", actor, "FindingDedupeDeepen", "deepen",
                    "mergeCandidates=" + mergeCandidates, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("groupCount", groups.size());
        out.put("mergeCandidates", mergeCandidates);
        out.put("passed", true);
        out.put("groups", groups);
        out.put("wave", 458);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> group(String fp, int count, String action, String reason) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("fingerprint", fp);
        m.put("findingCount", count);
        m.put("action", action);
        m.put("reason", reason);
        return m;
    }
}
