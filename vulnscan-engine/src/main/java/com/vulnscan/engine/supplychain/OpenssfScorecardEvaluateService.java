package com.vulnscan.engine.supplychain;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 365 — OpenSSF Scorecard evaluate/bridge lite.
 * Catalog-seeded check scores — not live scorecard.dev SaaS / not GitHub App.
 */
@Service
public class OpenssfScorecardEvaluateService {

    public static final String CUE =
            "OpenSSF Scorecard evaluate lite — seeded check scores; not scorecard.dev SaaS / not GitHub App";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> repos = new ConcurrentHashMap<>();

    public OpenssfScorecardEvaluateService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        List<Map<String, Object>> seeded = forceSeed ? seedRepos() : List.of();
        if (!dryRun && forceSeed) {
            for (Map<String, Object> r : seeded) {
                repos.put(String.valueOf(r.get("repo")), r);
            }
            auditService.record("SCORECARD_SYNC", actor, "OpenssfScorecard", "seed",
                    "repos=" + seeded.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("seeded", seeded.size());
        out.put("repos", dryRun ? seeded : new ArrayList<>(repos.values()));
        out.put("wave", 365);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        double minScore = body != null && body.get("minScore") != null
                ? Double.parseDouble(String.valueOf(body.get("minScore"))) : 5.0;
        if (repos.isEmpty()) {
            sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
        List<Map<String, Object>> failures = new ArrayList<>();
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> r : repos.values()) {
            double score = ((Number) r.getOrDefault("score", 0)).doubleValue();
            Map<String, Object> row = new LinkedHashMap<>(r);
            row.put("passed", score >= minScore);
            items.add(row);
            if (score < minScore) {
                failures.add(Map.of("repo", r.get("repo"), "score", score, "minScore", minScore));
            }
        }
        boolean passed = failures.isEmpty() && !items.isEmpty();
        if (!dryRun) {
            auditService.record("SCORECARD_EVALUATE", actor, "OpenssfScorecard", "evaluate",
                    "passed=" + passed + " failures=" + failures.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("passed", passed);
        out.put("minScore", minScore);
        out.put("repoCount", items.size());
        out.put("failureCount", failures.size());
        out.put("failures", failures);
        out.put("items", items);
        out.put("euArticleTags", List.of("CRA-Art13"));
        out.put("wave", 365);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        if (repos.isEmpty()) {
            for (Map<String, Object> r : seedRepos()) repos.putIfAbsent(String.valueOf(r.get("repo")), r);
        }
        double avg = repos.values().stream()
                .mapToDouble(r -> ((Number) r.getOrDefault("score", 0)).doubleValue())
                .average().orElse(0);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("repos", repos.size());
        out.put("averageScore", Math.round(avg * 10) / 10.0);
        out.put("items", new ArrayList<>(repos.values()));
        out.put("wave", 365);
        out.put("cue", CUE);
        return out;
    }

    private static List<Map<String, Object>> seedRepos() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(repo("github.com/example/api", 7.4, Map.of(
                "Binary-Artifacts", 10, "Branch-Protection", 6, "Code-Review", 8,
                "Dangerous-Workflow", 9, "Dependency-Update-Tool", 5, "Maintained", 8,
                "SAST", 7, "Vulnerabilities", 6)));
        list.add(repo("github.com/example/web", 4.2, Map.of(
                "Binary-Artifacts", 3, "Branch-Protection", 2, "Code-Review", 4,
                "Dangerous-Workflow", 5, "Dependency-Update-Tool", 1, "Maintained", 6,
                "SAST", 3, "Vulnerabilities", 4)));
        list.add(repo("github.com/example/lib", 8.1, Map.of(
                "Binary-Artifacts", 10, "Branch-Protection", 9, "Code-Review", 9,
                "Dangerous-Workflow", 10, "Dependency-Update-Tool", 8, "Maintained", 9,
                "SAST", 8, "Vulnerabilities", 7)));
        return list;
    }

    private static Map<String, Object> repo(String name, double score, Map<String, Integer> checks) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("repo", name);
        m.put("score", score);
        m.put("checks", checks);
        m.put("date", Instant.now().toString());
        m.put("source", "SEED");
        return m;
    }
}
