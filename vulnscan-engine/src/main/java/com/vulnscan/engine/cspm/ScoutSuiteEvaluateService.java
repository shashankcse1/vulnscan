package com.vulnscan.engine.cspm;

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
 * Wave 378 — Scout Suite CSPM evaluate lite.
 * Seeded multi-cloud findings — not Scout Suite SaaS / not Wiz CSPM.
 */
@Service
public class ScoutSuiteEvaluateService {

    public static final String CUE =
            "Scout Suite evaluate lite — seeded multi-cloud findings; not Scout Suite SaaS / not Wiz CSPM";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> findings = new ConcurrentHashMap<>();

    public ScoutSuiteEvaluateService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        List<Map<String, Object>> seeded = forceSeed ? seed() : List.of();
        if (!dryRun && forceSeed) {
            for (Map<String, Object> f : seeded) findings.put(String.valueOf(f.get("id")), f);
            auditService.record("SCOUTSUITE_SYNC", actor, "ScoutSuite", "seed",
                    "findings=" + seeded.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("seeded", seeded.size());
        out.put("findings", dryRun ? seeded : new ArrayList<>(findings.values()));
        out.put("wave", 378);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        if (findings.isEmpty()) {
            sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
        String provider = body != null && body.get("provider") != null
                ? String.valueOf(body.get("provider")).trim().toUpperCase(Locale.ROOT) : null;
        List<Map<String, Object>> failed = new ArrayList<>();
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> f : findings.values()) {
            if (provider != null && !provider.equalsIgnoreCase(String.valueOf(f.get("provider")))) continue;
            items.add(f);
            String sev = String.valueOf(f.getOrDefault("severity", "INFO")).toUpperCase(Locale.ROOT);
            if ("HIGH".equals(sev) || "CRITICAL".equals(sev)) failed.add(f);
        }
        if (!dryRun) {
            auditService.record("SCOUTSUITE_EVALUATE", actor, "ScoutSuite", "evaluate",
                    "failed=" + failed.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("passed", failed.isEmpty() && !items.isEmpty());
        out.put("findingCount", items.size());
        out.put("failed", failed.size());
        out.put("failedChecks", failed);
        out.put("items", items);
        out.put("euArticleTags", List.of("NIS2-Art21"));
        out.put("wave", 378);
        out.put("cue", CUE);
        return out;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(f("scout-1", "AWS", "iam-root-mfa", "CRITICAL", "Root account MFA disabled"));
        list.add(f("scout-2", "AWS", "s3-public-acl", "HIGH", "S3 bucket ACL allows public read"));
        list.add(f("scout-3", "AZURE", "storage-https", "HIGH", "Storage account allows HTTP"));
        list.add(f("scout-4", "GCP", "gke-legacy-auth", "MEDIUM", "GKE legacy ABAC enabled"));
        list.add(f("scout-5", "AWS", "sg-ssh-world", "CRITICAL", "Security group SSH 0.0.0.0/0"));
        return list;
    }

    private static Map<String, Object> f(String id, String provider, String check, String sev, String title) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("provider", provider);
        m.put("checkId", check);
        m.put("severity", sev);
        m.put("title", title);
        m.put("source", "SEED");
        m.put("evaluatedAt", Instant.now().toString());
        return m;
    }
}
