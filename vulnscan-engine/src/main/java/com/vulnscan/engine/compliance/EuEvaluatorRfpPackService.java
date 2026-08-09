package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.cnapp.LeadershipScorecardService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 485 — Evaluator RFP / procurement pack lite.
 * Questionnaire answer cues for buyer kits — not Gartner MQ / not notified-body.
 */
@Service
public class EuEvaluatorRfpPackService {

    public static final String CUE =
            "Evaluator RFP pack lite — procurement questionnaire cues; not Gartner MQ / not notified-body";

    private final ObjectProvider<LeadershipScorecardService> leadershipProvider;
    private final AuditService auditService;

    public EuEvaluatorRfpPackService(ObjectProvider<LeadershipScorecardService> leadershipProvider,
                                     AuditService auditService) {
        this.leadershipProvider = leadershipProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> generate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> answers = new ArrayList<>();
        answers.add(ans("Q1-self-hosted", "Yes — self-hosted Spring Boot control plane"));
        answers.add(ans("Q2-eu-residency", "Yes — residency policy evaluate cues (Wave 476)"));
        answers.add(ans("Q3-airgap", "Yes — air-gap kit / offline capsule verify cues"));
        answers.add(ans("Q4-cra-nis2-dora", "Yes — EU evidence orchestration + gap gate"));
        answers.add(ans("Q5-no-enisa-claim", "Honest — no live ENISA filing / no eIDAS seal claim"));
        answers.add(ans("Q6-oss-sensors", "Adapters over Trivy/Grype/Semgrep/Kubescape/…"));

        int honestGapCount = 0;
        LeadershipScorecardService ls = leadershipProvider.getIfAvailable();
        if (ls != null) {
            try {
                Map<String, Object> gaps = ls.honestGaps();
                if (gaps.get("count") instanceof Number n) honestGapCount = n.intValue();
            } catch (Exception ignored) {
                honestGapCount = 0;
            }
        }

        if (!dryRun) {
            auditService.record("EU_EVALUATOR_RFP_PACK", actor, "EvaluatorRfp", "generate",
                    "answers=" + answers.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("answerCount", answers.size());
        out.put("honestGapCount", honestGapCount);
        out.put("passed", answers.size() >= 5);
        out.put("answers", answers);
        out.put("wave", 485);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> ans(String id, String text) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("answer", text);
        return m;
    }
}
