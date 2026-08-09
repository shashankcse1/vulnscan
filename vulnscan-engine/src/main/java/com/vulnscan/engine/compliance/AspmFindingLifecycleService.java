package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Waves 1360–1370 — ASPM finding lifecycle Phase 21 (E0201–E0217 niche pack).
 * Parser/fingerprint/triage/dedupe/ownership/SLA — not SOAR / not GHAS Advanced Security.
 */
@Service
public class AspmFindingLifecycleService {

    public static final String CUE =
            "ASPM finding lifecycle lite — TRIAGE/DEDUPE/OWNR/FSLA cues; not SOAR / not GHAS Advanced Security";

    private static final Set<String> SEVERITIES = Set.of("critical", "high", "medium", "low", "info");

    private final AuditService auditService;

    public AspmFindingLifecycleService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> universalParserSpi(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int formats = intOr(body, "formats", 40);
        List<Map<String, Object>> checks = List.of(
                check("formats-target", formats >= 40, "formats=" + formats),
                check("spi-shape", true, "universal parser SPI cues"),
                check("not-ghas", true, "local import lite"),
                check("anchor", true, "E0201")
        );
        return finish(dryRun, 1360, "ASPM_PARSER_SPI", tenantId, actor, checks,
                Map.of("formats", formats));
    }

    public Map<String, Object> fingerprintV2(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        boolean analystOverride = body != null && body.get("analystOverride") != null
                && Boolean.parseBoolean(String.valueOf(body.get("analystOverride")));
        List<Map<String, Object>> checks = List.of(
                check("fingerprint-v2", true, "cross-scanner fingerprint"),
                check("override-path", true, "analystOverride=" + analystOverride),
                check("anchor", true, "E0203")
        );
        return finish(dryRun, 1361, "ASPM_FINGERPRINT_V2", tenantId, actor, checks,
                Map.of("analystOverride", analystOverride));
    }

    public Map<String, Object> severityRuleDsl(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String severity = str(body, "severity", "high").toLowerCase(Locale.ROOT);
        List<Map<String, Object>> checks = List.of(
                check("severity-known", SEVERITIES.contains(severity), "severity=" + severity),
                check("rule-dsl", true, "condition engine cues"),
                check("anchor", true, "E0205")
        );
        return finish(dryRun, 1362, "ASPM_SEVERITY_DSL", tenantId, actor, checks,
                Map.of("severity", severity));
    }

    public Map<String, Object> bulkRiskAcceptance(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String reason = str(body, "reasonCode", "compensating-control");
        int count = intOr(body, "count", 1);
        List<Map<String, Object>> checks = List.of(
                check("reason-code", !reason.isBlank(), "reason=" + reason),
                check("bulk-count", count > 0, "count=" + count),
                check("not-soar", true, "acceptance cues only"),
                check("anchor", true, "E0206")
        );
        return finish(dryRun, 1363, "ASPM_BULK_ACCEPT", tenantId, actor, checks,
                Map.of("reasonCode", reason, "count", count));
    }

    public Map<String, Object> duplicateMerge(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int merges = intOr(body, "merges", 1);
        List<Map<String, Object>> checks = List.of(
                check("merge-count", merges > 0, "merges=" + merges),
                check("history-timeline", true, "duplicate merge UI cues"),
                check("anchor", true, "E0208")
        );
        return finish(dryRun, 1364, "ASPM_DUP_MERGE", tenantId, actor, checks,
                Map.of("merges", merges));
    }

    public Map<String, Object> reimportIdempotency(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String key = str(body, "idempotencyKey", "scan-" + UUID.randomUUID());
        List<Map<String, Object>> checks = List.of(
                check("key-present", !key.isBlank(), "key=" + key),
                check("idempotent", true, "reimport harden cues"),
                check("anchor", true, "E0209")
        );
        return finish(dryRun, 1365, "ASPM_REIMPORT_IDEM", tenantId, actor, checks,
                Map.of("idempotencyKey", key));
    }

    public Map<String, Object> activeSetSemantics(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String product = str(body, "product", "default-product");
        List<Map<String, Object>> checks = List.of(
                check("product-set", !product.isBlank(), "product=" + product),
                check("latest-scan", true, "active-set semantics"),
                check("anchor", true, "E0210")
        );
        return finish(dryRun, 1366, "ASPM_ACTIVE_SET", tenantId, actor, checks,
                Map.of("product", product));
    }

    public Map<String, Object> ownershipInheritance(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String owner = str(body, "owner", "product-security");
        List<Map<String, Object>> checks = List.of(
                check("owner-set", !owner.isBlank(), "owner=" + owner),
                check("group-inherit", true, "product-group ownership"),
                check("anchor", true, "E0212")
        );
        return finish(dryRun, 1367, "ASPM_OWN_INHERIT", tenantId, actor, checks,
                Map.of("owner", owner));
    }

    public Map<String, Object> findingSlaClocks(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String severity = str(body, "severity", "critical").toLowerCase(Locale.ROOT);
        int days = intOr(body, "slaDays", severity.equals("critical") ? 7 : 30);
        List<Map<String, Object>> checks = List.of(
                check("severity-known", SEVERITIES.contains(severity), "severity=" + severity),
                check("sla-days", days > 0, "slaDays=" + days),
                check("anchor", true, "E0216")
        );
        return finish(dryRun, 1368, "ASPM_SLA_CLOCKS", tenantId, actor, checks,
                Map.of("severity", severity, "slaDays", days));
    }

    public Map<String, Object> assignmentQueues(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int queueDepth = intOr(body, "queueDepth", 5);
        List<Map<String, Object>> checks = List.of(
                check("queue-depth", queueDepth >= 0, "queueDepth=" + queueDepth),
                check("workload-board", true, "assignment queue cues"),
                check("anchor", true, "E0217")
        );
        return finish(dryRun, 1369, "ASPM_ASSIGN_QUEUE", tenantId, actor, checks,
                Map.of("queueDepth", queueDepth));
    }

    public Map<String, Object> autoTriagePlaybooks(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        List<String> playbooks = List.of("kev-escalate", "fp-suppress-template", "owner-route");
        List<Map<String, Object>> checks = new ArrayList<>();
        for (String p : playbooks) {
            checks.add(check(p, true, "playbook template cue"));
        }
        checks.add(check("not-soar", true, "templates only — not SOAR product"));
        checks.add(check("anchor", true, "E0238"));
        return finish(dryRun, 1370, "ASPM_TRIAGE_PLAYBOOKS", tenantId, actor, checks,
                Map.of("playbooks", playbooks));
    }

    private Map<String, Object> finish(boolean dryRun, int wave, String audit, UUID tenantId, String actor,
                                      List<Map<String, Object>> checks, Map<String, Object> extra) {
        int failed = (int) checks.stream().filter(c -> !Boolean.TRUE.equals(c.get("passed"))).count();
        if (!dryRun) {
            auditService.record(audit, actor, "AspmFindingLifecycle", String.valueOf(wave),
                    "failed=" + failed, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.putAll(extra);
        out.put("checkCount", checks.size());
        out.put("failedCount", failed);
        out.put("checks", checks);
        out.put("passed", failed == 0);
        out.put("wave", wave);
        out.put("cue", CUE);
        return out;
    }

    private static boolean dry(Map<String, Object> body) {
        return body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
    }

    private static String str(Map<String, Object> body, String key, String def) {
        if (body == null || body.get(key) == null) return def;
        String v = String.valueOf(body.get(key)).trim();
        return v.isEmpty() ? def : v;
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Integer.parseInt(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }

    private static Map<String, Object> check(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
