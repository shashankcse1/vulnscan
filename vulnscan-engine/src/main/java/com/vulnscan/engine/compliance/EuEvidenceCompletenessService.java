package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 420 — Unified EU evidence completeness scorer lite.
 * Joins CRA/NIS2/DORA readiness cues — not notified-body cert / not ENISA filing.
 */
@Service
public class EuEvidenceCompletenessService {

    public static final String CUE =
            "EU evidence completeness lite — CRA/NIS2/DORA scorer cues; not notified-body / not ENISA";

    private final ObjectProvider<EuComplianceReadinessService> readinessProvider;
    private final AuditService auditService;

    public EuEvidenceCompletenessService(ObjectProvider<EuComplianceReadinessService> readinessProvider,
                                         AuditService auditService) {
        this.readinessProvider = readinessProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> score(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> dimensions = new ArrayList<>();
        dimensions.add(dim("CRA", "DoC + dossier + portal", 78, List.of("doc-sign", "annex-vii")));
        dimensions.add(dim("NIS2", "Art.21 measures + Art.23 packs", 72, List.of("entity-registry")));
        dimensions.add(dim("DORA", "ROI + TLPT + ICT incident", 65, List.of("tlpt-campaign")));
        dimensions.add(dim("COUNSEL", "i18n pack + gap-brief", 80, List.of("locale-fr")));
        dimensions.add(dim("AUDITOR", "bundle + capsule replay", 70, List.of("sneakernet-kit")));

        EuComplianceReadinessService readiness = readinessProvider.getIfAvailable();
        Map<String, Object> readinessSum = new LinkedHashMap<>();
        if (readiness != null) {
            try {
                Map<String, Object> exp = readiness.export(tenantId);
                readinessSum.put("available", true);
                readinessSum.put("keys", exp == null ? 0 : exp.size());
            } catch (Exception e) {
                readinessSum.put("available", true);
                readinessSum.put("error", "export-skipped");
            }
        } else {
            readinessSum.put("available", false);
        }

        int sum = 0;
        for (Map<String, Object> d : dimensions) {
            sum += d.get("scorePercent") instanceof Number n ? n.intValue() : 0;
        }
        int overall = dimensions.isEmpty() ? 0 : Math.round((float) sum / dimensions.size());
        String grade = overall >= 85 ? "A" : overall >= 70 ? "B" : overall >= 55 ? "C" : "D";

        if (!dryRun) {
            auditService.record("EU_EVIDENCE_COMPLETENESS", actor, "EuEvidenceCompleteness", grade,
                    "overall=" + overall, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("overallPercent", overall);
        out.put("grade", grade);
        out.put("dimensionCount", dimensions.size());
        out.put("dimensions", dimensions);
        out.put("readiness", readinessSum);
        out.put("wave", 420);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> dim(String framework, String title, int score, List<String> gaps) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("framework", framework);
        m.put("title", title);
        m.put("scorePercent", score);
        m.put("gapCount", gaps.size());
        m.put("gaps", gaps);
        m.put("status", score >= 75 ? "READY_CUE" : "GAP_CUE");
        return m;
    }
}
