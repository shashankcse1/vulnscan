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
 * Wave 366 — AllStar policy bridge lite.
 * Seeded org policy pass/fail cues — not live AllStar GitHub App / not org admin SaaS.
 */
@Service
public class AllStarPolicyBridgeService {

    public static final String CUE =
            "AllStar policy bridge lite — seeded org policy cues; not live AllStar GitHub App";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> policies = new ConcurrentHashMap<>();

    public AllStarPolicyBridgeService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        List<Map<String, Object>> seeded = forceSeed ? seed() : List.of();
        if (!dryRun && forceSeed) {
            for (Map<String, Object> p : seeded) policies.put(String.valueOf(p.get("policyId")), p);
            auditService.record("ALLSTAR_SYNC", actor, "AllStar", "seed",
                    "policies=" + seeded.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("seeded", seeded.size());
        out.put("policies", dryRun ? seeded : new ArrayList<>(policies.values()));
        out.put("wave", 366);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        if (policies.isEmpty()) {
            sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
        List<Map<String, Object>> failures = new ArrayList<>();
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> p : policies.values()) {
            boolean ok = Boolean.TRUE.equals(p.get("passed"));
            items.add(p);
            if (!ok) {
                failures.add(Map.of(
                        "policyId", p.get("policyId"),
                        "repo", p.get("repo"),
                        "detail", p.getOrDefault("detail", "policy failed")));
            }
        }
        boolean passed = failures.isEmpty() && !items.isEmpty();
        if (!dryRun) {
            auditService.record("ALLSTAR_EVALUATE", actor, "AllStar", "evaluate",
                    "passed=" + passed + " failures=" + failures.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("passed", passed);
        out.put("policyCount", items.size());
        out.put("failureCount", failures.size());
        out.put("failures", failures);
        out.put("items", items);
        out.put("euArticleTags", List.of("CRA-Art13", "NIS2-Art21"));
        out.put("wave", 366);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        if (policies.isEmpty()) {
            for (Map<String, Object> p : seed()) policies.putIfAbsent(String.valueOf(p.get("policyId")), p);
        }
        long pass = policies.values().stream().filter(p -> Boolean.TRUE.equals(p.get("passed"))).count();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policies", policies.size());
        out.put("passed", pass);
        out.put("failed", policies.size() - pass);
        out.put("items", new ArrayList<>(policies.values()));
        out.put("wave", 366);
        out.put("cue", CUE);
        return out;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(pol("branch-protection", "github.com/example/api", true, "default branch protected"));
        list.add(pol("binary-artifacts", "github.com/example/web", false, "checked-in binaries detected"));
        list.add(pol("security-policy", "github.com/example/lib", true, "SECURITY.md present"));
        list.add(pol("outside-collaborators", "github.com/example/web", false, "outside collaborator write access"));
        return list;
    }

    private static Map<String, Object> pol(String id, String repo, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("policyId", id);
        m.put("repo", repo);
        m.put("passed", passed);
        m.put("detail", detail);
        m.put("evaluatedAt", Instant.now().toString());
        m.put("source", "SEED");
        m.put("severity", passed ? "INFO" : "HIGH");
        return m;
    }
}
