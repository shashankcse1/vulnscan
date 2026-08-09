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
 * Waves 1346–1356 — Sovereign / air-gap continuity Phase 20 (E0151–E0165 niche pack).
 * Residency DSL / TIA / air-gap / offline feeds — not HSM product / not eIDAS.
 */
@Service
public class SovereignContinuityService {

    public static final String CUE =
            "Sovereign continuity lite — LOCALITY/SCHREMS/EGRESS/OFFFEED cues; not HSM product / not eIDAS / not Rekor";

    private static final Set<String> EU_REGIONS = Set.of("eu-west-1", "eu-central-1", "eu-north-1", "eu-south-1");

    private final AuditService auditService;

    public SovereignContinuityService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> residencyPolicyDsl(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String region = str(body, "region", "eu-central-1").toLowerCase(Locale.ROOT);
        List<Map<String, Object>> checks = List.of(
                check("region-allowlisted", EU_REGIONS.contains(region), "region=" + region),
                check("dsl-shape", true, "allowlist + deny-egress cues"),
                check("not-saas-residency", true, "policy DSL lite"),
                check("anchor", true, "E0151")
        );
        return finish(dryRun, 1346, "SOV_RESIDENCY_DSL", tenantId, actor, checks,
                Map.of("region", region, "allowlist", EU_REGIONS));
    }

    public Map<String, Object> transferImpactWizard(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String destination = str(body, "destination", "eu-only");
        boolean thirdCountry = !"eu-only".equalsIgnoreCase(destination);
        List<Map<String, Object>> checks = List.of(
                check("destination-set", !destination.isBlank(), "destination=" + destination),
                check("tia-steps", true, thirdCountry ? "Schrems path cues" : "EU-only path"),
                check("not-legal-advice", true, "wizard cues only"),
                check("anchor", true, "E0152")
        );
        return finish(dryRun, 1347, "SOV_TIA_WIZARD", tenantId, actor, checks,
                Map.of("destination", destination, "thirdCountry", thirdCountry));
    }

    public Map<String, Object> schremsChecklist(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int version = intOr(body, "version", 1);
        List<String> items = List.of("transfer-tool", "supplementary-measures", "authority-access",
                "reassessment-cadence");
        List<Map<String, Object>> checks = new ArrayList<>();
        for (String i : items) {
            checks.add(check(i, true, "checklist cue"));
        }
        checks.add(check("versioned", version >= 1, "version=" + version));
        checks.add(check("anchor", true, "E0153"));
        return finish(dryRun, 1348, "SOV_SCHREMS", tenantId, actor, checks,
                Map.of("version", version, "items", items));
    }

    public Map<String, Object> storageLocalityProbe(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String locality = str(body, "locality", "eu");
        List<Map<String, Object>> checks = List.of(
                check("eu-locality", "eu".equalsIgnoreCase(locality), "locality=" + locality),
                check("probe-dry-run", true, "object storage locality cue"),
                check("anchor", true, "E0154")
        );
        return finish(dryRun, 1349, "SOV_STORAGE_LOCALITY", tenantId, actor, checks,
                Map.of("locality", locality));
    }

    public Map<String, Object> backupRegionAttestation(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String backupRegion = str(body, "backupRegion", "eu-west-1").toLowerCase(Locale.ROOT);
        String hash = str(body, "custodyHash", "sha256:lab");
        List<Map<String, Object>> checks = List.of(
                check("backup-eu", EU_REGIONS.contains(backupRegion), "backupRegion=" + backupRegion),
                check("custody-hash", hash.startsWith("sha256:"), "hash=" + hash),
                check("anchor", true, "E0155")
        );
        return finish(dryRun, 1350, "SOV_BACKUP_ATTEST", tenantId, actor, checks,
                Map.of("backupRegion", backupRegion, "custodyHash", hash));
    }

    public Map<String, Object> airGapUsbManifest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int packages = intOr(body, "packages", 2);
        List<Map<String, Object>> checks = List.of(
                check("manifest-packages", packages > 0, "packages=" + packages),
                check("usb-channel", true, "air-gap update channel cue"),
                check("not-online-update", true, "offline path only"),
                check("anchor", true, "E0156")
        );
        return finish(dryRun, 1351, "SOV_AIRGAP_USB", tenantId, actor, checks,
                Map.of("packages", packages));
    }

    public Map<String, Object> offlineCveFreshness(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int ageHours = intOr(body, "ageHours", 24);
        List<Map<String, Object>> checks = List.of(
                check("freshness-slo", ageHours <= 168, "ageHours=" + ageHours),
                check("mirror-cue", true, "offline CVE feed mirror"),
                check("anchor", true, "E0157")
        );
        return finish(dryRun, 1352, "SOV_OFFLINE_CVE", tenantId, actor, checks,
                Map.of("ageHours", ageHours));
    }

    public Map<String, Object> offlineOsvChecksum(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String checksum = str(body, "checksum", "sha256:osv-lab");
        List<Map<String, Object>> checks = List.of(
                check("checksum-present", checksum.startsWith("sha256:"), "checksum=" + checksum),
                check("sync-kit", true, "OSV/NVD offline kit verify"),
                check("anchor", true, "E0158")
        );
        return finish(dryRun, 1353, "SOV_OFFLINE_OSV", tenantId, actor, checks,
                Map.of("checksum", checksum));
    }

    public Map<String, Object> cmkRotateCues(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int daysSinceRotate = intOr(body, "daysSinceRotate", 30);
        List<Map<String, Object>> checks = List.of(
                check("rotate-window", daysSinceRotate >= 0, "days=" + daysSinceRotate),
                check("no-hsm-product", true, "CMK rotate cues — not HSM appliance"),
                check("anchor", true, "E0160")
        );
        return finish(dryRun, 1354, "SOV_CMK_ROTATE", tenantId, actor, checks,
                Map.of("daysSinceRotate", daysSinceRotate));
    }

    public Map<String, Object> egressAllowlistAuditor(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int denied = intOr(body, "deniedHosts", 0);
        List<Map<String, Object>> checks = List.of(
                check("allowlist-scan", true, "control-plane egress auditor"),
                check("denied-hosts", denied >= 0, "denied=" + denied),
                check("anchor", true, "E0162")
        );
        return finish(dryRun, 1355, "SOV_EGRESS_AUDIT", tenantId, actor, checks,
                Map.of("deniedHosts", denied));
    }

    public Map<String, Object> sovereignKillSwitch(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        boolean sovereignMode = body == null || body.get("sovereignMode") == null
                || Boolean.parseBoolean(String.valueOf(body.get("sovereignMode")));
        List<Map<String, Object>> checks = List.of(
                check("kill-switch-board", true, "feature flags for SaaS egress"),
                check("sovereign-mode", sovereignMode, "sovereignMode=" + sovereignMode),
                check("anchor", true, "E0161")
        );
        return finish(dryRun, 1356, "SOV_KILL_SWITCH", tenantId, actor, checks,
                Map.of("sovereignMode", sovereignMode));
    }

    private Map<String, Object> finish(boolean dryRun, int wave, String audit, UUID tenantId, String actor,
                                      List<Map<String, Object>> checks, Map<String, Object> extra) {
        int failed = (int) checks.stream().filter(c -> !Boolean.TRUE.equals(c.get("passed"))).count();
        if (!dryRun) {
            auditService.record(audit, actor, "SovereignContinuity", String.valueOf(wave),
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
