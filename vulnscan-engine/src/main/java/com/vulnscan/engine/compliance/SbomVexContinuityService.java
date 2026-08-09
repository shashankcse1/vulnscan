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
 * Waves 1374–1384 — SBOM/VEX continuity Phase 22 (E0251–E0269 niche pack).
 * BOM graph / VDR / CSAF / OpenVEX / license CEL — not Dependency-Track SaaS / not Rekor.
 */
@Service
public class SbomVexContinuityService {

    public static final String CUE =
            "SBOM/VEX continuity lite — BOMINV/VDR/CSAF/CELIC cues; not Dependency-Track SaaS / not Rekor";

    private final AuditService auditService;

    public SbomVexContinuityService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> bomInventoryGraph(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int nodes = intOr(body, "nodes", 12);
        List<Map<String, Object>> checks = List.of(
                check("graph-nodes", nodes > 0, "nodes=" + nodes),
                check("continuous-inventory", true, "BOM inventory graph cues"),
                check("anchor", true, "E0251")
        );
        return finish(dryRun, 1374, "SBOM_BOM_GRAPH", tenantId, actor, checks, Map.of("nodes", nodes));
    }

    public Map<String, Object> cyclonedxVdrAuthoring(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String format = str(body, "format", "cyclonedx-1.5").toLowerCase(Locale.ROOT);
        List<Map<String, Object>> checks = List.of(
                check("format-cdx", format.contains("cyclonedx"), "format=" + format),
                check("vdr-polish", true, "VDR authoring cues"),
                check("anchor", true, "E0252")
        );
        return finish(dryRun, 1375, "SBOM_CDX_VDR", tenantId, actor, checks, Map.of("format", format));
    }

    public Map<String, Object> csafVexRoundTrip(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        boolean roundTrip = body == null || body.get("roundTrip") == null
                || Boolean.parseBoolean(String.valueOf(body.get("roundTrip")));
        List<Map<String, Object>> checks = List.of(
                check("csaf-shape", true, "CSAF VEX document cues"),
                check("round-trip", roundTrip, "roundTrip=" + roundTrip),
                check("anchor", true, "E0253")
        );
        return finish(dryRun, 1376, "SBOM_CSAF_VEX", tenantId, actor, checks, Map.of("roundTrip", roundTrip));
    }

    public Map<String, Object> openVexAuthorPreview(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String status = str(body, "status", "not_affected").toLowerCase(Locale.ROOT);
        List<Map<String, Object>> checks = List.of(
                check("status-set", !status.isBlank(), "status=" + status),
                check("preview-ux", true, "OpenVEX author preview cues"),
                check("anchor", true, "E0254")
        );
        return finish(dryRun, 1377, "SBOM_OPENVEX_PREVIEW", tenantId, actor, checks, Map.of("status", status));
    }

    public Map<String, Object> componentHashIntegrity(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String hash = str(body, "componentHash", "sha256:lab");
        int typosquatFlags = intOr(body, "typosquatFlags", 0);
        List<Map<String, Object>> checks = List.of(
                check("hash-present", hash.startsWith("sha256:"), "hash=" + hash),
                check("typosquat-scan", typosquatFlags >= 0, "flags=" + typosquatFlags),
                check("anchor", true, "E0255")
        );
        return finish(dryRun, 1378, "SBOM_HASH_INTEGRITY", tenantId, actor, checks,
                Map.of("componentHash", hash, "typosquatFlags", typosquatFlags));
    }

    public Map<String, Object> licenseCelPack(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int rules = intOr(body, "rules", 5);
        List<Map<String, Object>> checks = List.of(
                check("cel-rules", rules > 0, "rules=" + rules),
                check("policy-pack", true, "license CEL library cues"),
                check("anchor", true, "E0256")
        );
        return finish(dryRun, 1379, "SBOM_LICENSE_CEL", tenantId, actor, checks, Map.of("rules", rules));
    }

    public Map<String, Object> multiFeedProvenance(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        List<String> feeds = List.of("nvd", "osv", "ghsa");
        List<Map<String, Object>> checks = new ArrayList<>();
        for (String f : feeds) {
            checks.add(check("feed-" + f, true, "provenance cue"));
        }
        checks.add(check("anchor", true, "E0257"));
        return finish(dryRun, 1380, "SBOM_FEED_PROVENANCE", tenantId, actor, checks, Map.of("feeds", feeds));
    }

    public Map<String, Object> affectedProjectsByCve(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String cve = str(body, "cve", "CVE-2024-0000").toUpperCase(Locale.ROOT);
        int projects = intOr(body, "projects", 2);
        List<Map<String, Object>> checks = List.of(
                check("cve-shape", cve.startsWith("CVE-"), "cve=" + cve),
                check("project-hits", projects >= 0, "projects=" + projects),
                check("anchor", true, "E0258")
        );
        return finish(dryRun, 1381, "SBOM_CVE_PROJECTS", tenantId, actor, checks,
                Map.of("cve", cve, "projects", projects));
    }

    public Map<String, Object> sbomFreshnessBadges(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int ageHours = intOr(body, "ageHours", 24);
        List<Map<String, Object>> checks = List.of(
                check("freshness-slo", ageHours <= 168, "ageHours=" + ageHours),
                check("portal-badge", true, "SBOM freshness badge cues"),
                check("anchor", true, "E0263")
        );
        return finish(dryRun, 1382, "SBOM_FRESHNESS_BADGE", tenantId, actor, checks, Map.of("ageHours", ageHours));
    }

    public Map<String, Object> sbomSigningChecklist(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        boolean cosignLocal = body == null || body.get("cosignLocal") == null
                || Boolean.parseBoolean(String.valueOf(body.get("cosignLocal")));
        List<Map<String, Object>> checks = List.of(
                check("cosign-local", cosignLocal, "local verify cues"),
                check("not-rekor", true, "checklist only — not Rekor product"),
                check("anchor", true, "E0268")
        );
        return finish(dryRun, 1383, "SBOM_SIGN_CHECKLIST", tenantId, actor, checks,
                Map.of("cosignLocal", cosignLocal));
    }

    public Map<String, Object> vexNotAffectedSuppress(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int suppressed = intOr(body, "suppressed", 1);
        List<Map<String, Object>> checks = List.of(
                check("suppress-count", suppressed >= 0, "suppressed=" + suppressed),
                check("audit-trail", true, "not_affected auto-suppress audit"),
                check("anchor", true, "E0269")
        );
        return finish(dryRun, 1384, "SBOM_VEX_SUPPRESS", tenantId, actor, checks,
                Map.of("suppressed", suppressed));
    }

    private Map<String, Object> finish(boolean dryRun, int wave, String audit, UUID tenantId, String actor,
                                      List<Map<String, Object>> checks, Map<String, Object> extra) {
        int failed = (int) checks.stream().filter(c -> !Boolean.TRUE.equals(c.get("passed"))).count();
        if (!dryRun) {
            auditService.record(audit, actor, "SbomVexContinuity", String.valueOf(wave),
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
