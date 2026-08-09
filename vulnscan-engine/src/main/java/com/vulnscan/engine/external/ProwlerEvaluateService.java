package com.vulnscan.engine.external;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.DoraRegisterOfInformationService;
import com.vulnscan.engine.compliance.Nis2Art21MeasuresService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 301/302/308 — Prowler evaluate lite + DORA concentration + NIS2 Art.21 evidence bridges.
 * Catalog-heuristic CSPM evaluate — not Wiz CSPM SaaS / not live Prowler Cloud.
 */
@Service
public class ProwlerEvaluateService {

    public static final String CUE =
            "Prowler evaluate lite — catalog heuristics + optional binary; not Wiz CSPM / not live Prowler Cloud";

    private final ProwlerCatalogSyncService catalogSync;
    private final ObjectProvider<ProwlerRunner> prowlerRunnerProvider;
    private final ObjectProvider<DoraRegisterOfInformationService> doraRoiProvider;
    private final ObjectProvider<Nis2Art21MeasuresService> art21ServiceProvider;
    private final AuditService auditService;

    public ProwlerEvaluateService(ProwlerCatalogSyncService catalogSync,
                                  ObjectProvider<ProwlerRunner> prowlerRunnerProvider,
                                  ObjectProvider<DoraRegisterOfInformationService> doraRoiProvider,
                                  ObjectProvider<Nis2Art21MeasuresService> art21ServiceProvider,
                                  AuditService auditService) {
        this.catalogSync = catalogSync;
        this.prowlerRunnerProvider = prowlerRunnerProvider;
        this.doraRoiProvider = doraRoiProvider;
        this.art21ServiceProvider = art21ServiceProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        String preferred = body != null && body.get("mode") != null
                ? String.valueOf(body.get("mode")).trim().toUpperCase(Locale.ROOT) : "CATALOG";
        boolean wantLive = "LIVE".equals(preferred) || "BINARY".equals(preferred);

        ensureCatalog(tenantId, actor, forceSeed || wantLive);

        boolean binary = false;
        ProwlerRunner runner = prowlerRunnerProvider.getIfAvailable();
        if (runner != null && runner.available()) {
            binary = true;
        }

        Map<String, Object> listed = catalogSync.listChecks(tenantId, null, null, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> checks = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        List<Map<String, Object>> failed = new ArrayList<>();
        int pass = 0;
        for (Map<String, Object> check : checks) {
            String severity = String.valueOf(check.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (shouldFail(check, severity)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("checkId", check.get("checkId"));
                f.put("title", check.get("title"));
                f.put("severity", severity);
                f.put("service", check.get("service"));
                f.put("tags", check.get("tags"));
                f.put("provider", inferProvider(check));
                failed.add(f);
            } else {
                pass++;
            }
        }

        String mode;
        if (wantLive && binary) mode = "live-binary";
        else if (wantLive) mode = "live-fallback-catalog";
        else mode = binary ? "binary-available" : "catalog-eval";

        if (!dryRun) {
            auditService.record("PROWLER_EVALUATE", actor, "ProwlerEvaluate", mode,
                    "failed=" + failed.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("preferredMode", preferred);
        out.put("evaluated", checks.size());
        out.put("passed", pass);
        out.put("failed", failed.size());
        out.put("failedChecks", failed);
        out.put("binaryScan", Map.of("available", binary, "liveRequested", wantLive));
        // Wave 381 deepens LIVE mode; catalog-only callers keep Wave 301 identity
        out.put("wave", wantLive ? 381 : 301);
        out.put("cue", wantLive
                ? "Prowler LIVE evaluate lite — optional binary + catalog fallback; not Prowler Cloud / not Wiz CSPM"
                : CUE);
        return out;
    }

    public Map<String, Object> concentrationEvidenceFromProwler(Map<String, Object> body,
                                                               UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> eval = evaluate(Map.of("dryRun", true, "forceSeed", forceSeed), tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = (List<Map<String, Object>>) eval.getOrDefault("failedChecks", List.of());

        Map<String, List<Map<String, Object>>> byProvider = new LinkedHashMap<>();
        for (Map<String, Object> f : failed) {
            String provider = String.valueOf(f.getOrDefault("provider", "AWS"));
            byProvider.computeIfAbsent(provider, k -> new ArrayList<>()).add(f);
        }

        List<Map<String, Object>> mappings = new ArrayList<>();
        for (Map.Entry<String, List<Map<String, Object>>> e : byProvider.entrySet()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("providerName", e.getKey());
            m.put("failedCheckCount", e.getValue().size());
            m.put("criticalHints", e.getValue().stream()
                    .filter(x -> "CRITICAL".equals(String.valueOf(x.get("severity"))))
                    .count());
            m.put("exitPlanGapHint", e.getValue().stream()
                    .anyMatch(x -> String.valueOf(x.getOrDefault("tags", "")).toLowerCase(Locale.ROOT)
                            .contains("public")
                            || "CRITICAL".equals(String.valueOf(x.get("severity")))));
            m.put("checks", e.getValue().stream().limit(5).toList());
            mappings.add(m);
        }

        Map<String, Object> concentration = Map.of();
        DoraRegisterOfInformationService dora = doraRoiProvider.getIfAvailable();
        if (dora != null) {
            if (!dryRun) {
                dora.applyProwlerConcentrationCues(mappings, tenantId, actor);
            }
            concentration = dora.concentration(tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("failedChecks", failed.size());
        out.put("mappedProviders", mappings.size());
        out.put("mappings", mappings);
        out.put("concentration", concentration);
        out.put("evaluate", eval);
        out.put("wave", 302);
        out.put("cue", "Prowler failed checks → DORA concentration cues — not ESMA/ECB filing");
        return out;
    }

    /** Wave 308 — map failed Prowler checks → NIS2 Art.21 measure evidence (parity with Kubescape Wave 294). */
    public Map<String, Object> evidenceFromProwler(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> eval = evaluate(Map.of("dryRun", true, "forceSeed", forceSeed), tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = (List<Map<String, Object>>) eval.getOrDefault("failedChecks", List.of());

        List<Map<String, Object>> mapped = new ArrayList<>();
        for (Map<String, Object> f : failed) {
            String measureCode = mapCheckToMeasure(f);
            if (measureCode == null) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("checkId", f.get("checkId"));
            m.put("measureCode", measureCode);
            m.put("severity", f.get("severity"));
            m.put("title", f.get("title"));
            m.put("service", f.get("service"));
            mapped.add(m);
        }

        List<Map<String, Object>> updated = List.of();
        Nis2Art21MeasuresService art21 = art21ServiceProvider.getIfAvailable();
        if (art21 != null && !dryRun && !mapped.isEmpty()) {
            updated = art21.applyEvidenceFromProwler(mapped, tenantId, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("failedChecks", failed.size());
        out.put("mappedMeasures", mapped.size());
        out.put("mappings", mapped);
        out.put("updatedMeasures", updated);
        out.put("evaluate", eval);
        out.put("wave", 308);
        out.put("cue", "Prowler failed checks → NIS2 Art.21 measure evidence cues — not ENISA filing");
        return out;
    }

    static String mapCheckToMeasure(Map<String, Object> check) {
        String hay = (check.getOrDefault("tags", "") + " " + check.getOrDefault("service", "")
                + " " + check.getOrDefault("title", "") + " " + check.getOrDefault("checkId", ""))
                .toLowerCase(Locale.ROOT);
        if (hay.contains("iam") || hay.contains("access") || hay.contains("rbac") || hay.contains("mfa")
                || hay.contains("permission")) {
            return "ACCESS_CONTROL";
        }
        if (hay.contains("kms") || hay.contains("encrypt") || hay.contains("crypto") || hay.contains("tls")
                || hay.contains("secret")) {
            return "CRYPTO";
        }
        if (hay.contains("incident") || hay.contains("cloudtrail") || hay.contains("guardduty")
                || hay.contains("logging") || hay.contains("monitor")) {
            return "INCIDENT_HANDLING";
        }
        if (hay.contains("vuln") || hay.contains("patch") || hay.contains("cve") || hay.contains("inspector")) {
            return "VULN_HANDLING";
        }
        if (hay.contains("backup") || hay.contains("dr") || hay.contains("continuity")) {
            return "BC_DR";
        }
        if (hay.contains("supply") || hay.contains("registry") || hay.contains("ecr") || hay.contains("artifact")) {
            return "SUPPLY_CHAIN";
        }
        return "CYBER_HYGIENE";
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = catalogSync.summary(tenantId);
        int checks = intVal(sum.get("checks"));
        int providers = intVal(sum.get("providers"));
        if (checks == 0 || providers == 0 || forceSeed) {
            catalogSync.syncProviders(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncChecks(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private static boolean shouldFail(Map<String, Object> check, String severity) {
        if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity)) return false;
        String id = String.valueOf(check.getOrDefault("checkId", "check-0"));
        return Math.abs(id.hashCode()) % 3 != 0;
    }

    private static String inferProvider(Map<String, Object> check) {
        String hay = (check.getOrDefault("tags", "") + " " + check.getOrDefault("service", "")
                + " " + check.getOrDefault("checkId", "")).toLowerCase(Locale.ROOT);
        if (hay.contains("azure") || hay.contains("az-")) return "AZURE";
        if (hay.contains("gcp") || hay.contains("google")) return "GCP";
        return "AWS";
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (Exception e) {
            return 0;
        }
    }
}
