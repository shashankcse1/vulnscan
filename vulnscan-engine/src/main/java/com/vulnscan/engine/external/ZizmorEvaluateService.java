package com.vulnscan.engine.external;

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
 * Wave 372 — zizmor GitHub Actions security bridge lite.
 * Seeded workflow findings — not live zizmor SaaS / not GitHub Advanced Security.
 */
@Service
public class ZizmorEvaluateService {

    public static final String CUE =
            "zizmor evaluate lite — seeded GHA workflow findings; not zizmor SaaS / not GHAS";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> findings = new ConcurrentHashMap<>();

    public ZizmorEvaluateService(AuditService auditService) {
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
            auditService.record("ZIZMOR_SYNC", actor, "Zizmor", "seed",
                    "findings=" + seeded.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("seeded", seeded.size());
        out.put("findings", dryRun ? seeded : new ArrayList<>(findings.values()));
        out.put("wave", 372);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        if (findings.isEmpty()) {
            sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
        List<Map<String, Object>> failed = new ArrayList<>();
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> f : findings.values()) {
            items.add(f);
            String sev = String.valueOf(f.getOrDefault("severity", "INFO")).toUpperCase(Locale.ROOT);
            if ("HIGH".equals(sev) || "CRITICAL".equals(sev)) failed.add(f);
        }
        boolean passed = failed.isEmpty() && !items.isEmpty();
        if (!dryRun) {
            auditService.record("ZIZMOR_EVALUATE", actor, "Zizmor", "evaluate",
                    "failed=" + failed.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("passed", passed);
        out.put("findingCount", items.size());
        out.put("failed", failed.size());
        out.put("failedRules", failed);
        out.put("items", items);
        out.put("euArticleTags", List.of("CRA-Art13"));
        out.put("wave", 372);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> designTagsFromZizmor(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> eval = evaluate(body == null
                ? Map.of("dryRun", true, "forceSeed", true) : body, tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = eval.get("failedRules") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        List<Map<String, Object>> tagged = new ArrayList<>();
        for (Map<String, Object> f : failed) {
            Map<String, Object> t = new LinkedHashMap<>(f);
            t.put("designTags", List.of("CRA-Art13", "secure-ci", "gha-hardening"));
            t.put("article", "CRA Art.13");
            tagged.add(t);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("taggedFindings", tagged);
        out.put("count", tagged.size());
        out.put("evaluate", eval);
        out.put("wave", 372);
        out.put("cue", CUE);
        return out;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(finding("ziz-1", "unpinned-action", "CRITICAL",
                ".github/workflows/ci.yml", "uses: actions/checkout@main — pin to SHA"));
        list.add(finding("ziz-2", "pull-request-target", "HIGH",
                ".github/workflows/pr.yml", "pull_request_target with write permissions"));
        list.add(finding("ziz-3", "script-injection", "HIGH",
                ".github/workflows/release.yml", "untrusted ${{ github.event }} interpolation"));
        list.add(finding("ziz-4", "permissions-write-all", "MEDIUM",
                ".github/workflows/deploy.yml", "permissions: write-all"));
        return list;
    }

    private static Map<String, Object> finding(String id, String rule, String sev, String path, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("ruleId", rule);
        m.put("severity", sev);
        m.put("location", path);
        m.put("detail", detail);
        m.put("source", "SEED");
        m.put("evaluatedAt", Instant.now().toString());
        return m;
    }
}
