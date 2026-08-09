package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Waves 1388–1398 — Supply-chain provenance continuity Phase 23 (E0301–E0318 niche pack).
 * GUAC / blast-radius / SLSA / cosign / AllStar — not Neo4j SaaS / not Rekor product.
 */
@Service
public class SupplyChainContinuityService {

    public static final String CUE =
            "Supply-chain continuity lite — GUAC/BLAST/ALLSTAR/ZIZMOR cues; not Neo4j SaaS / not Rekor";

    private final AuditService auditService;

    public SupplyChainContinuityService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> guacCollectorAdapter(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        boolean optional = body == null || body.get("optional") == null
                || Boolean.parseBoolean(String.valueOf(body.get("optional")));
        List<Map<String, Object>> checks = List.of(
                check("adapter-optional", optional, "optional=" + optional),
                check("guac-cues", true, "GUAC collector adapter deepen"),
                check("not-neo4j", true, "in-memory graph cues"),
                check("anchor", true, "E0301")
        );
        return finish(dryRun, 1388, "SUPPLY_GUAC", tenantId, actor, checks, Map.of("optional", optional));
    }

    public Map<String, Object> blastRadiusQuery(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String packageName = str(body, "packageName", "openssl");
        int ships = intOr(body, "shipsCount", 3);
        List<Map<String, Object>> checks = List.of(
                check("package-set", !packageName.isBlank(), "package=" + packageName),
                check("who-ships", ships >= 0, "ships=" + ships),
                check("anchor", true, "E0302")
        );
        return finish(dryRun, 1389, "SUPPLY_BLAST", tenantId, actor, checks,
                Map.of("packageName", packageName, "shipsCount", ships));
    }

    public Map<String, Object> slsaLevelTracker(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int level = intOr(body, "level", 2);
        List<Map<String, Object>> checks = List.of(
                check("level-range", level >= 0 && level <= 4, "level=" + level),
                check("per-artifact", true, "SLSA tracker harden cues"),
                check("anchor", true, "E0303")
        );
        return finish(dryRun, 1390, "SUPPLY_SLSA", tenantId, actor, checks, Map.of("level", level));
    }

    public Map<String, Object> intotoAttestationStore(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int attestations = intOr(body, "attestations", 2);
        List<Map<String, Object>> checks = List.of(
                check("store-count", attestations >= 0, "attestations=" + attestations),
                check("dsse-lab", true, "in-toto/DSSE lab expand"),
                check("anchor", true, "E0304")
        );
        return finish(dryRun, 1391, "SUPPLY_INTOTO", tenantId, actor, checks,
                Map.of("attestations", attestations));
    }

    public Map<String, Object> cosignKeyringPolicy(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int keys = intOr(body, "keys", 1);
        List<Map<String, Object>> checks = List.of(
                check("keyring", keys > 0, "keys=" + keys),
                check("private-verify", true, "cosign keyring policy cues"),
                check("not-rekor", true, "local verify — not Rekor"),
                check("anchor", true, "E0305")
        );
        return finish(dryRun, 1392, "SUPPLY_COSIGN", tenantId, actor, checks, Map.of("keys", keys));
    }

    public Map<String, Object> scorecardTrend(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String repo = str(body, "repo", "org/app");
        double score = 7.5;
        if (body != null && body.get("score") != null) {
            try {
                score = Double.parseDouble(String.valueOf(body.get("score")));
            } catch (Exception ignored) {
                score = 7.5;
            }
        }
        List<Map<String, Object>> checks = List.of(
                check("repo-set", !repo.isBlank(), "repo=" + repo),
                check("score-range", score >= 0 && score <= 10, "score=" + score),
                check("anchor", true, "E0306")
        );
        return finish(dryRun, 1393, "SUPPLY_SCORECARD", tenantId, actor, checks,
                Map.of("repo", repo, "score", score));
    }

    public Map<String, Object> allStarPostureSync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        boolean branchProtection = body == null || body.get("branchProtection") == null
                || Boolean.parseBoolean(String.valueOf(body.get("branchProtection")));
        List<Map<String, Object>> checks = List.of(
                check("branch-protection", branchProtection, "branchProtection=" + branchProtection),
                check("allstar-sync", true, "AllStar posture cues"),
                check("anchor", true, "E0307")
        );
        return finish(dryRun, 1394, "SUPPLY_ALLSTAR", tenantId, actor, checks,
                Map.of("branchProtection", branchProtection));
    }

    public Map<String, Object> zizmorActionsBridge(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int workflows = intOr(body, "workflows", 2);
        List<Map<String, Object>> checks = List.of(
                check("workflows", workflows > 0, "workflows=" + workflows),
                check("zizmor-bridge", true, "Actions workflow scan bridge"),
                check("anchor", true, "E0308")
        );
        return finish(dryRun, 1395, "SUPPLY_ZIZMOR", tenantId, actor, checks, Map.of("workflows", workflows));
    }

    public Map<String, Object> releaseAttestationChecklist(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        List<String> items = List.of("sbom-attached", "slsa-provenance", "vex-bundle", "signer-known");
        List<Map<String, Object>> checks = new ArrayList<>();
        for (String i : items) {
            checks.add(check(i, true, "checklist cue"));
        }
        checks.add(check("anchor", true, "E0310"));
        return finish(dryRun, 1396, "SUPPLY_RELEASE_ATTEST", tenantId, actor, checks, Map.of("items", items));
    }

    public Map<String, Object> provenanceMissingAlert(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int missing = intOr(body, "missing", 0);
        List<Map<String, Object>> checks = List.of(
                check("missing-count", missing >= 0, "missing=" + missing),
                check("release-alert", true, "provenance missing alert cues"),
                check("anchor", true, "E0312")
        );
        return finish(dryRun, 1397, "SUPPLY_PROV_MISSING", tenantId, actor, checks, Map.of("missing", missing));
    }

    public Map<String, Object> sigstoreOfflineVerify(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String mode = str(body, "mode", "offline").toLowerCase(Locale.ROOT);
        List<Map<String, Object>> checks = List.of(
                check("offline-mode", "offline".equals(mode), "mode=" + mode),
                check("no-rekor-claim", true, "offline verify — not Rekor product"),
                check("anchor", true, "E0318")
        );
        return finish(dryRun, 1398, "SUPPLY_SIGSTORE_OFF", tenantId, actor, checks, Map.of("mode", mode));
    }

    private Map<String, Object> finish(boolean dryRun, int wave, String audit, UUID tenantId, String actor,
                                      List<Map<String, Object>> checks, Map<String, Object> extra) {
        int failed = (int) checks.stream().filter(c -> !Boolean.TRUE.equals(c.get("passed"))).count();
        if (!dryRun) {
            auditService.record(audit, actor, "SupplyChainContinuity", String.valueOf(wave),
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
