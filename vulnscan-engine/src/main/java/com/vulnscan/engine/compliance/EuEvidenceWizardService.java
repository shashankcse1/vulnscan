package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 421 — EU evidence productization wizard lite.
 * Step cues for manufacturer/operator journey — not GRC SaaS wizard product.
 */
@Service
public class EuEvidenceWizardService {

    public static final String CUE =
            "EU evidence wizard lite — journey step cues; not GRC SaaS / not notified-body workflow";

    private final ObjectProvider<EuEvidenceCompletenessService> completenessProvider;
    private final AuditService auditService;

    public EuEvidenceWizardService(ObjectProvider<EuEvidenceCompletenessService> completenessProvider,
                                   AuditService auditService) {
        this.completenessProvider = completenessProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> plan(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String role = body != null && body.get("role") != null
                ? String.valueOf(body.get("role")).trim().toLowerCase(Locale.ROOT) : "manufacturer";

        List<Map<String, Object>> steps = new ArrayList<>();
        steps.add(step(1, "completeness", "Score CRA/NIS2/DORA completeness", "POST /api/v1/compliance/eu/evidence/completeness"));
        steps.add(step(2, "dossier", "Fill Annex VII dossier gaps", "POST /api/v1/compliance/cra/dossiers/completeness/evaluate"));
        steps.add(step(3, "doc", "Generate/sign DoC family", "POST /api/v1/compliance/cra/docs/family/sync"));
        steps.add(step(4, "portal", "Publish manufacturer portal board", "POST /api/v1/compliance/cra/portal/board"));
        steps.add(step(5, "authority", "Art.23 / eDelivery dry-run", "POST /api/v1/compliance/eu/authority/edelivery/simulate"));
        steps.add(step(6, "auditor", "Export auditor replay pack", "POST /api/v1/compliance/eu/auditor-pack/replay"));
        if ("operator".equals(role) || "fi".equals(role) || "dora".equals(role)) {
            steps.add(step(7, "tlpt", "Bind DORA TLPT campaign", "POST /api/v1/compliance/dora/tlpt/campaigns/evaluate"));
        }

        Map<String, Object> completeness = Map.of();
        EuEvidenceCompletenessService scorer = completenessProvider.getIfAvailable();
        if (scorer != null) {
            completeness = scorer.score(Map.of("dryRun", true), tenantId, actor);
        }

        if (!dryRun) {
            auditService.record("EU_EVIDENCE_WIZARD", actor, "EuEvidenceWizard", role,
                    "steps=" + steps.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("role", role);
        out.put("stepCount", steps.size());
        out.put("steps", steps);
        out.put("nextStep", steps.isEmpty() ? null : steps.get(0));
        Map<String, Object> scoreCue = new LinkedHashMap<>();
        scoreCue.put("overallPercent", completeness.get("overallPercent"));
        scoreCue.put("grade", completeness.get("grade"));
        scoreCue.put("wave", completeness.get("wave"));
        out.put("completenessCue", scoreCue);
        out.put("wave", 421);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> step(int n, String id, String title, String ref) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("order", n);
        m.put("id", id);
        m.put("title", title);
        m.put("ref", ref);
        m.put("status", n == 1 ? "NEXT" : "PENDING");
        return m;
    }
}
