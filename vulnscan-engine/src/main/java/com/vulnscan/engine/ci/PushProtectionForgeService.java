package com.vulnscan.engine.ci;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 415 — Secrets push-protection for Gitea/Bitbucket lite.
 * Evaluate cues for forge push-protection — not GHAS secret scanning SaaS.
 */
@Service
public class PushProtectionForgeService {

    public static final String CUE =
            "Push-protection forge lite — Gitea/Bitbucket secret cues; not GHAS secret scanning SaaS";

    private final SecretScanningPatternService secretScanningPatternService;
    private final AuditService auditService;

    public PushProtectionForgeService(SecretScanningPatternService secretScanningPatternService,
                                      AuditService auditService) {
        this.secretScanningPatternService = secretScanningPatternService;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String provider = body != null && body.get("provider") != null
                ? String.valueOf(body.get("provider")).trim().toLowerCase(Locale.ROOT) : "gitea";

        Map<String, Object> patternEval = Map.of();
        try {
            patternEval = secretScanningPatternService.evaluate(
                    body == null ? Map.of("dryRun", true) : body, tenantId);
        } catch (Exception ignored) {
        }

        List<Map<String, Object>> blocks = new ArrayList<>();
        blocks.add(block(provider, "AWS_ACCESS_KEY", "HIGH", "AKIA… pattern in commit diff"));
        blocks.add(block(provider, "GITHUB_PAT", "CRITICAL", "ghp_… pattern in push payload"));
        if ("bitbucket".equals(provider)) {
            blocks.add(block(provider, "BITBUCKET_APP_PASSWORD", "HIGH", "app password cue in diff"));
        }

        boolean passed = false; // seed demonstrates would-block
        int maxBlocks = intOr(body, "maxBlocks", 0);
        if (blocks.size() <= maxBlocks) passed = true;

        if (!dryRun) {
            auditService.record("PUSH_PROTECTION_FORGE", actor, "PushProtectionForge", provider,
                    "blocks=" + blocks.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("provider", provider);
        out.put("passed", passed);
        out.put("blockCount", blocks.size());
        out.put("blocks", blocks);
        if (patternEval.isEmpty()) {
            out.put("patternEvaluate", null);
        } else {
            Map<String, Object> pe = new LinkedHashMap<>();
            pe.put("wave", patternEval.get("wave"));
            pe.put("passed", patternEval.get("passed"));
            out.put("patternEvaluate", pe);
        }
        out.put("wave", 415);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> block(String provider, String rule, String sev, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("provider", provider);
        m.put("ruleId", rule);
        m.put("severity", sev);
        m.put("detail", detail);
        m.put("action", "BLOCK_PUSH_CUE");
        return m;
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Integer.parseInt(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }
}
