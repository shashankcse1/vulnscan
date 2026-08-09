package com.vulnscan.engine.supplychain;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 374 — OpenSSF Scorecard → CRA Art.13 evidence bridge.
 * Tags failing Scorecard checks as Art.13 design cues — not scorecard.dev SaaS.
 */
@Service
public class ScorecardArt13EvidenceService {

    public static final String CUE =
            "Scorecard→Art.13 evidence lite — failing checks tagged as design cues; not scorecard.dev SaaS";

    private final OpenssfScorecardEvaluateService scorecardService;
    private final AuditService auditService;

    public ScorecardArt13EvidenceService(OpenssfScorecardEvaluateService scorecardService,
                                         AuditService auditService) {
        this.scorecardService = scorecardService;
        this.auditService = auditService;
    }

    public Map<String, Object> evidenceFromScorecard(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> eval = scorecardService.evaluate(
                body == null ? Map.of("dryRun", true, "forceSeed", true, "minScore", 5.0)
                        : body, tenantId, actor);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = eval.get("items") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        List<Map<String, Object>> tagged = new ArrayList<>();
        for (Map<String, Object> repo : items) {
            Object checks = repo.get("checks");
            if (!(checks instanceof Map<?, ?> cmap)) continue;
            for (Map.Entry<?, ?> e : cmap.entrySet()) {
                int score = e.getValue() instanceof Number n ? n.intValue() : 0;
                if (score >= 7) continue;
                Map<String, Object> t = new LinkedHashMap<>();
                t.put("repo", repo.get("repo"));
                t.put("check", e.getKey());
                t.put("checkScore", score);
                t.put("designTags", List.of("CRA-Art13", "secure-by-design", "openssf-scorecard"));
                t.put("article", "CRA Art.13");
                t.put("severity", score < 4 ? "HIGH" : "MEDIUM");
                tagged.add(t);
            }
        }

        if (!dryRun) {
            auditService.record("SCORECARD_ART13_EVIDENCE", actor, "ScorecardArt13", "evidence",
                    "tagged=" + tagged.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("taggedFindings", tagged);
        out.put("count", tagged.size());
        out.put("mappedObligations", Math.min(tagged.size(), 5));
        out.put("evaluate", Map.of(
                "passed", eval.get("passed"),
                "repoCount", eval.get("repoCount"),
                "failureCount", eval.get("failureCount"),
                "wave", eval.get("wave")));
        out.put("euArticleTags", List.of("CRA-Art13"));
        out.put("wave", 374);
        out.put("cue", CUE);
        return out;
    }
}
