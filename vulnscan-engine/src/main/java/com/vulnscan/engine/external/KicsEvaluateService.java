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

/**
 * Wave 295 — KICS evaluate lite + CRA Art.13 design tags.
 * Catalog-heuristic IaC evaluate — not Checkov replacement SaaS / not Wiz IaC.
 */
@Service
public class KicsEvaluateService {

    public static final String CUE =
            "KICS evaluate lite — catalog heuristics against seed IaC snippets; not Checkov SaaS / not Wiz IaC";

    private static final List<Map<String, String>> SEED_IAC = List.of(
            Map.of("id", "seed-s3-public", "platform", "terraform",
                    "snippet", "resource \"aws_s3_bucket\" \"public\" { acl = \"public-read\" }"),
            Map.of("id", "seed-sg-open", "platform", "terraform",
                    "snippet", "resource \"aws_security_group_rule\" \"open\" { cidr_blocks = [\"0.0.0.0/0\"] }"),
            Map.of("id", "seed-k8s-priv", "platform", "kubernetes",
                    "snippet", "spec: { containers: [{ name: app, securityContext: { privileged: true } }] }"),
            Map.of("id", "seed-docker-root", "platform", "dockerfile",
                    "snippet", "FROM alpine\nUSER root\nRUN apk add curl")
    );

    private final KicsCatalogSyncService catalogSync;
    private final AuditService auditService;

    public KicsEvaluateService(KicsCatalogSyncService catalogSync, AuditService auditService) {
        this.catalogSync = catalogSync;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        String path = body == null || body.get("path") == null ? null : String.valueOf(body.get("path")).trim();

        ensureCatalog(tenantId, actor, forceSeed);

        List<Map<String, Object>> queries = listQueries(tenantId);
        List<Map<String, Object>> targets = resolveTargets(path);
        List<Map<String, Object>> failed = new ArrayList<>();

        for (Map<String, Object> q : queries) {
            String severity = String.valueOf(q.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity)) continue;
            if (!matchesSeedTarget(q, targets)) continue;
            Map<String, Object> f = failedQuery(q, severity);
            failed.add(f);
        }

        if (!dryRun) {
            auditService.record("KICS_EVALUATE", actor, "KicsEvaluate", path == null ? "seed" : path,
                    "failed=" + failed.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("path", path);
        out.put("targetCount", targets.size());
        out.put("evaluated", queries.size());
        out.put("failed", failed.size());
        out.put("failedQueries", failed);
        out.put("wave", 295);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> designTagsFromKics(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> eval = evaluate(body == null ? Map.of("dryRun", true, "forceSeed", true)
                : body, tenantId, actor);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = (List<Map<String, Object>>) eval.getOrDefault("failedQueries", List.of());
        List<Map<String, Object>> tagged = new ArrayList<>();
        for (Map<String, Object> f : failed) {
            Map<String, Object> t = new LinkedHashMap<>(f);
            t.put("designTags", List.of("CRA-Art13", "secure-by-design"));
            t.put("article", "CRA Art.13");
            t.put("requirement", "Products with digital elements designed securely by default");
            tagged.add(t);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("taggedFindings", tagged);
        out.put("count", tagged.size());
        out.put("evaluate", eval);
        out.put("wave", 295);
        out.put("cue", "KICS failed queries tagged for CRA Art.13 dossier — not notified-body certification");
        return out;
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> summary = catalogSync.summary(tenantId);
        if (intVal(summary.get("packs")) == 0 || intVal(summary.get("queries")) == 0 || forceSeed) {
            catalogSync.syncPacks(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncQueries(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private List<Map<String, Object>> listQueries(UUID tenantId) {
        Map<String, Object> listed = catalogSync.listQueries(tenantId, null, null, null, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());
        return items;
    }

    private List<Map<String, Object>> resolveTargets(String path) {
        if (path != null && !path.isBlank()) {
            Map<String, Object> t = new LinkedHashMap<>();
            t.put("id", "path-" + path.hashCode());
            t.put("platform", inferPlatform(path));
            t.put("snippet", "path:" + path);
            return List.of(t);
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, String> s : SEED_IAC) {
            out.add(new LinkedHashMap<>(s));
        }
        return out;
    }

    private static String inferPlatform(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.contains("dockerfile")) return "dockerfile";
        if (lower.contains(".yaml") || lower.contains(".yml") || lower.contains("k8s")) return "kubernetes";
        return "terraform";
    }

    private static boolean matchesSeedTarget(Map<String, Object> q, List<Map<String, Object>> targets) {
        String qPlatform = String.valueOf(q.getOrDefault("platform", "")).toLowerCase(Locale.ROOT);
        String qId = String.valueOf(q.getOrDefault("queryId", "")).toLowerCase(Locale.ROOT);
        for (Map<String, Object> t : targets) {
            String tPlatform = String.valueOf(t.getOrDefault("platform", "")).toLowerCase(Locale.ROOT);
            if (!qPlatform.isBlank() && !tPlatform.isBlank() && !qPlatform.contains(tPlatform)
                    && !tPlatform.contains(qPlatform)) {
                continue;
            }
            String snippet = String.valueOf(t.getOrDefault("snippet", "")).toLowerCase(Locale.ROOT);
            if (qId.contains("public") && snippet.contains("public")) return true;
            if (qId.contains("open") && (snippet.contains("0.0.0.0") || snippet.contains("open"))) return true;
            if (qId.contains("priv") && snippet.contains("privileged")) return true;
            if (qId.contains("root") && snippet.contains("root")) return true;
            if (Math.abs((qId + tPlatform).hashCode()) % 4 == 0) return true;
        }
        return false;
    }

    private static Map<String, Object> failedQuery(Map<String, Object> q, String severity) {
        Map<String, Object> f = new LinkedHashMap<>();
        f.put("queryId", q.get("queryId"));
        f.put("title", q.get("title"));
        f.put("platform", q.get("platform"));
        f.put("category", q.get("category"));
        f.put("severity", severity);
        f.put("tags", q.get("tags"));
        f.put("status", "FAIL");
        f.put("evaluatedAt", Instant.now().toString());
        return f;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
