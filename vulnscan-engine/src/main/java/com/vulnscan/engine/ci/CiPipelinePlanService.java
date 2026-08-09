package com.vulnscan.engine.ci;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 406/407 — CI pipeline plan lite (GH Actions matrix + GitLab component cues).
 * Orchestration plan for scan→SARIF→OPA→EU-gate→decorate — not GHAS SaaS / not SecObserve Cloud.
 */
@Service
public class CiPipelinePlanService {

    public static final String CUE =
            "CI pipeline plan lite — forge-agnostic scan→SARIF→gate→decorate; not GHAS SaaS / not SecObserve Cloud";

    private final AuditService auditService;

    public CiPipelinePlanService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> plan(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String forge = body != null && body.get("forge") != null
                ? String.valueOf(body.get("forge")).trim().toLowerCase(Locale.ROOT) : "github";
        String policy = body != null && body.get("policy") != null
                ? String.valueOf(body.get("policy")) : "release";
        List<String> failOn = List.of("CRA", "NIS2");
        if (body != null && body.get("failOn") instanceof List<?> list && !list.isEmpty()) {
            List<String> custom = new ArrayList<>();
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) custom.add(String.valueOf(o).trim().toUpperCase(Locale.ROOT));
            }
            if (!custom.isEmpty()) failOn = custom;
        }

        List<Map<String, Object>> steps = new ArrayList<>();
        steps.add(step(1, "scan", "Run VulnScan CODE/SCA/IAC matrix", "samples/ci/" + forgePath(forge)));
        steps.add(step(2, "sarif-merge", "Merge multi-scanner SARIF + EU tags", "POST /api/v1/aspm/sarif-merge"));
        steps.add(step(3, "opa", "Evaluate OPA pack (" + policy + ")", "policies/opa/ci.rego"));
        steps.add(step(4, "eu-evidence-gate", "EU evidence gap gate failOn=" + failOn,
                "POST /api/v1/compliance/eu/evidence-gap-gate/evaluate"));
        steps.add(step(5, "decorate", "PR/MR Check decoration (dryRun default)",
                "POST /api/v1/scans/{id}/ci/decorate"));

        Map<String, Object> forgeHints = new LinkedHashMap<>();
        if ("gitlab".equals(forge)) {
            forgeHints.put("component", "samples/ci/gitlab-ci/component/vulnscan-gate/");
            forgeHints.put("euGateSample", "samples/ci/gitlab-ci/vulnscan-eu-evidence-gate.yml");
            forgeHints.put("wave", 407);
        } else {
            forgeHints.put("workflow", "samples/ci/github-actions/");
            forgeHints.put("compositeAction", ".github/actions/vulnscan-scan");
            forgeHints.put("euGateSample", "samples/ci/github-actions/vulnscan-eu-evidence-gate.yml");
            forgeHints.put("wave", 406);
        }

        if (!dryRun) {
            auditService.record("CI_PIPELINE_PLAN", actor, "CiPipelinePlan", forge,
                    "steps=" + steps.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forge", forge);
        out.put("policy", policy);
        out.put("failOn", failOn);
        out.put("stepCount", steps.size());
        out.put("steps", steps);
        out.put("forgeHints", forgeHints);
        out.put("plannedAt", Instant.now().toString());
        out.put("wave", "gitlab".equals(forge) ? 407 : 406);
        out.put("cue", CUE);
        return out;
    }

    private static String forgePath(String forge) {
        return switch (forge) {
            case "gitlab" -> "gitlab-ci";
            case "bitbucket" -> "bitbucket-pipelines";
            case "gitea" -> "gitea";
            case "azure" -> "azure";
            case "jenkins" -> "jenkins";
            default -> "github-actions";
        };
    }

    private static Map<String, Object> step(int n, String id, String title, String ref) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("order", n);
        m.put("id", id);
        m.put("title", title);
        m.put("ref", ref);
        return m;
    }
}
