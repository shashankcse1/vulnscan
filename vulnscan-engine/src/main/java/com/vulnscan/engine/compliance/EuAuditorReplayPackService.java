package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 425 — Auditor replay pack lite.
 * Sneakernet kit over bundles + capsules + article-trace — not GRC auditor SaaS / not eIDAS.
 */
@Service
public class EuAuditorReplayPackService {

    public static final String CUE =
            "EU auditor replay pack lite — sneakernet kit cues; not GRC auditor SaaS / not eIDAS";

    private final ObjectProvider<EuAuditorBundleService> bundleProvider;
    private final ObjectProvider<EuArticleTraceabilityService> articleProvider;
    private final AuditService auditService;

    public EuAuditorReplayPackService(ObjectProvider<EuAuditorBundleService> bundleProvider,
                                      ObjectProvider<EuArticleTraceabilityService> articleProvider,
                                      AuditService auditService) {
        this.bundleProvider = bundleProvider;
        this.articleProvider = articleProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> generate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> artifacts = new ArrayList<>();
        artifacts.add(artifact("auditor-bundle", "application/json", "/api/v1/compliance/eu/bundles"));
        artifacts.add(artifact("article-trace", "application/json", "/api/v1/compliance/eu/articles"));
        artifacts.add(artifact("evidence-capsule", "application/octet-stream", "/api/v1/capsules"));
        artifacts.add(artifact("counsel-pack", "text/markdown", "/api/v1/compliance/eu/counsel-pack"));
        artifacts.add(artifact("readiness-export", "application/json", "/api/v1/compliance/eu/readiness"));

        Map<String, Object> deps = new LinkedHashMap<>();
        deps.put("auditorBundle", bundleProvider.getIfAvailable() != null);
        deps.put("articleTrace", articleProvider.getIfAvailable() != null);

        List<String> replaySteps = List.of(
                "1. Export auditor bundle (dryRun ok)",
                "2. Attach signed evidence capsules",
                "3. Include article-trace CSV/JSON",
                "4. Verify offline with --local capsule verify",
                "5. Hand to evaluator USB / air-gap share");

        if (!dryRun) {
            auditService.record("EU_AUDITOR_REPLAY_PACK", actor, "EuAuditorReplayPack", "generate",
                    "artifacts=" + artifacts.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("artifactCount", artifacts.size());
        out.put("artifacts", artifacts);
        out.put("replaySteps", replaySteps);
        out.put("dependencies", deps);
        out.put("generatedAt", Instant.now().toString());
        out.put("wave", 425);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> export(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> pack = generate(body, tenantId, actor);
        Map<String, Object> out = new LinkedHashMap<>(pack);
        out.put("format", body != null && body.get("format") != null
                ? String.valueOf(body.get("format")) : "manifest-json");
        out.put("exportCue", "Write manifest + artifact paths to sneakernet folder — not live share SaaS");
        return out;
    }

    private static Map<String, Object> artifact(String kind, String media, String path) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kind", kind);
        m.put("mediaType", media);
        m.put("path", path);
        m.put("required", true);
        return m;
    }
}
