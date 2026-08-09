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
 * Waves 1402–1412 — CSPM/KSPM continuity Phase 24 (E0351–E0366 niche pack).
 * Scout / Steampipe / toxic combo / admission — not Wiz SaaS / not live cluster daemon.
 */
@Service
public class CspmKspmContinuityService {

    public static final String CUE =
            "CSPM/KSPM continuity lite — SCOUT/STEAM/TOXIC/ADMITR cues; not Wiz SaaS / not live admission webhook product";

    private static final Set<String> CLOUDS = Set.of("aws", "azure", "gcp", "multi");

    private final AuditService auditService;

    public CspmKspmContinuityService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> scoutSuiteImport(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String cloud = str(body, "cloud", "multi").toLowerCase(Locale.ROOT);
        List<Map<String, Object>> checks = List.of(
                check("cloud-known", CLOUDS.contains(cloud), "cloud=" + cloud),
                check("scout-import", true, "Scout Suite multi-cloud import cues"),
                check("not-wiz", true, "import lite — not Wiz"),
                check("anchor", true, "E0351")
        );
        return finish(dryRun, 1402, "CSPM_SCOUT", tenantId, actor, checks, Map.of("cloud", cloud));
    }

    public Map<String, Object> steampipeSqlLibrary(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int queries = intOr(body, "queries", 8);
        List<Map<String, Object>> checks = List.of(
                check("query-count", queries > 0, "queries=" + queries),
                check("sql-library", true, "Steampipe saved SQL posture cues"),
                check("anchor", true, "E0352")
        );
        return finish(dryRun, 1403, "CSPM_STEAM", tenantId, actor, checks, Map.of("queries", queries));
    }

    public Map<String, Object> openscapBaselineIngest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int hosts = intOr(body, "hosts", 2);
        List<Map<String, Object>> checks = List.of(
                check("hosts", hosts > 0, "hosts=" + hosts),
                check("openscap", true, "host baseline ingest cues"),
                check("anchor", true, "E0353")
        );
        return finish(dryRun, 1404, "CSPM_OPENSCAP", tenantId, actor, checks, Map.of("hosts", hosts));
    }

    public Map<String, Object> prowlerEvaluatePath(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        boolean optionalLive = body == null || body.get("optionalLive") == null
                || Boolean.parseBoolean(String.valueOf(body.get("optionalLive")));
        List<Map<String, Object>> checks = List.of(
                check("optional-live", optionalLive, "optionalLive=" + optionalLive),
                check("prowler-path", true, "evaluate path cues — not SaaS"),
                check("anchor", true, "E0354")
        );
        return finish(dryRun, 1405, "CSPM_PROWLER", tenantId, actor, checks,
                Map.of("optionalLive", optionalLive));
    }

    public Map<String, Object> kubescapeClusterMode(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String mode = str(body, "mode", "report-only").toLowerCase(Locale.ROOT);
        List<Map<String, Object>> checks = List.of(
                check("mode-safe", mode.contains("report") || "offline".equals(mode), "mode=" + mode),
                check("not-daemon", true, "optional cluster scan mode cues"),
                check("anchor", true, "E0355")
        );
        return finish(dryRun, 1406, "CSPM_KUBESCAPE", tenantId, actor, checks, Map.of("mode", mode));
    }

    public Map<String, Object> assetChangeTimeline(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int events = intOr(body, "events", 5);
        List<Map<String, Object>> checks = List.of(
                check("events", events >= 0, "events=" + events),
                check("timeline-ui", true, "cloud asset change timeline cues"),
                check("anchor", true, "E0356")
        );
        return finish(dryRun, 1407, "CSPM_TIMELINE", tenantId, actor, checks, Map.of("events", events));
    }

    public Map<String, Object> publicExposureWatcher(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int exposed = intOr(body, "exposed", 0);
        List<Map<String, Object>> checks = List.of(
                check("exposed-count", exposed >= 0, "exposed=" + exposed),
                check("watcher-cues", true, "public exposure continuous watcher"),
                check("anchor", true, "E0357")
        );
        return finish(dryRun, 1408, "CSPM_EXPOSURE", tenantId, actor, checks, Map.of("exposed", exposed));
    }

    public Map<String, Object> toxicComboLibrary(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int combos = intOr(body, "combos", 3);
        List<Map<String, Object>> checks = List.of(
                check("combo-count", combos > 0, "combos=" + combos),
                check("yaml-editable", true, "toxic combo YAML library cues"),
                check("anchor", true, "E0359")
        );
        return finish(dryRun, 1409, "CSPM_TOXIC", tenantId, actor, checks, Map.of("combos", combos));
    }

    public Map<String, Object> cisNistMappingPack(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        List<String> frameworks = List.of("CIS", "NIST-CSF");
        List<Map<String, Object>> checks = new ArrayList<>();
        for (String f : frameworks) {
            checks.add(check("map-" + f.toLowerCase(Locale.ROOT), true, "mapping cue"));
        }
        checks.add(check("anchor", true, "E0362"));
        return finish(dryRun, 1410, "CSPM_CIS_NIST", tenantId, actor, checks, Map.of("frameworks", frameworks));
    }

    public Map<String, Object> admissionReportOnly(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String mode = str(body, "mode", "report-only").toLowerCase(Locale.ROOT);
        List<Map<String, Object>> checks = List.of(
                check("report-only", mode.contains("report"), "mode=" + mode),
                check("not-webhook-product", true, "collector cues — not live admission webhook"),
                check("anchor", true, "E0363")
        );
        return finish(dryRun, 1411, "CSPM_ADMITR", tenantId, actor, checks, Map.of("mode", mode));
    }

    public Map<String, Object> namespaceIsolationBoard(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int namespaces = intOr(body, "namespaces", 4);
        List<Map<String, Object>> checks = List.of(
                check("namespaces", namespaces > 0, "namespaces=" + namespaces),
                check("isolation-board", true, "KSPM namespace isolation cues"),
                check("anchor", true, "E0366")
        );
        return finish(dryRun, 1412, "CSPM_NSISO", tenantId, actor, checks, Map.of("namespaces", namespaces));
    }

    private Map<String, Object> finish(boolean dryRun, int wave, String audit, UUID tenantId, String actor,
                                      List<Map<String, Object>> checks, Map<String, Object> extra) {
        int failed = (int) checks.stream().filter(c -> !Boolean.TRUE.equals(c.get("passed"))).count();
        if (!dryRun) {
            auditService.record(audit, actor, "CspmKspmContinuity", String.valueOf(wave),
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
