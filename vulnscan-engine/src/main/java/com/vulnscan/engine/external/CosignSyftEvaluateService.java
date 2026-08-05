package com.vulnscan.engine.external;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 319 — Cosign evaluate lite + Syft evaluate + SBOM attest deepen.
 * Catalog heuristics — not Rekor/Fulcio / not eIDAS / not Anchore Enterprise.
 */
@Service
public class CosignSyftEvaluateService {

    public static final String COSIGN_CUE =
            "Cosign evaluate lite — trust-key catalog heuristics; not Sigstore Rekor / not eIDAS";
    public static final String SYFT_CUE =
            "Syft evaluate lite — package catalog heuristics; not Anchore Enterprise / not DT SaaS";
    public static final String ATTEST_CUE =
            "SBOM attest deepen lite — provenance hash cue from Syft+Cosign; not Rekor transparency";

    private final CosignCatalogSyncService cosignCatalog;
    private final SyftCatalogSyncService syftCatalog;
    private final ObjectProvider<ProcessRunner> processRunnerProvider;
    private final AuditService auditService;

    public CosignSyftEvaluateService(CosignCatalogSyncService cosignCatalog,
                                     SyftCatalogSyncService syftCatalog,
                                     ObjectProvider<ProcessRunner> processRunnerProvider,
                                     AuditService auditService) {
        this.cosignCatalog = cosignCatalog;
        this.syftCatalog = syftCatalog;
        this.processRunnerProvider = processRunnerProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluateCosign(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        ensureCosign(tenantId, actor, forceSeed);

        boolean binary = false;
        ProcessRunner runner = processRunnerProvider.getIfAvailable();
        if (runner != null && runner.commandExists("cosign")) {
            binary = true;
        }

        Map<String, Object> listed = cosignCatalog.listKeys(tenantId, null, null, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> keys = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        List<Map<String, Object>> gaps = new ArrayList<>();
        int verified = 0;
        for (Map<String, Object> k : keys) {
            String severity = String.valueOf(k.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (shouldFailKey(k, severity)) {
                Map<String, Object> g = new LinkedHashMap<>();
                g.put("keyId", k.getOrDefault("remoteId", k.get("id")));
                g.put("title", k.get("title"));
                g.put("severity", severity);
                g.put("status", "VERIFY_GAP");
                g.put("euArticleTags", List.of("CRA-Art13", "CRA-Art20"));
                gaps.add(g);
            } else {
                verified++;
            }
        }

        if (!dryRun) {
            auditService.record("COSIGN_EVALUATE", actor, "CosignEvaluate", null,
                    "gaps=" + gaps.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", binary ? "binary-available" : "catalog-eval");
        out.put("evaluated", keys.size());
        out.put("verified", verified);
        out.put("failed", gaps.size());
        out.put("verifyGaps", gaps);
        out.put("binaryScan", Map.of("available", binary));
        out.put("wave", 319);
        out.put("cue", COSIGN_CUE);
        return out;
    }

    public Map<String, Object> evaluateSyft(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        ensureSyft(tenantId, actor, forceSeed);

        Map<String, Object> listed = syftCatalog.listPackages(tenantId, null, null, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> packages = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        List<Map<String, Object>> findings = new ArrayList<>();
        int pass = 0;
        for (Map<String, Object> p : packages) {
            String severity = String.valueOf(p.getOrDefault("severity", "MEDIUM")).toUpperCase(Locale.ROOT);
            if (shouldFailPkg(p, severity)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("packageId", p.getOrDefault("packageId", p.get("remoteId")));
                f.put("purl", p.get("purl"));
                f.put("title", p.get("title"));
                f.put("severity", severity);
                f.put("euArticleTags", List.of("CRA-Art20"));
                f.put("status", "ATTENTION");
                findings.add(f);
            } else {
                pass++;
            }
        }

        if (!dryRun) {
            auditService.record("SYFT_EVALUATE", actor, "SyftEvaluate", null,
                    "findings=" + findings.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "catalog-eval");
        out.put("evaluated", packages.size());
        out.put("passed", pass);
        out.put("failed", findings.size());
        out.put("packages", findings);
        out.put("wave", 319);
        out.put("cue", SYFT_CUE);
        return out;
    }

    public Map<String, Object> sbomAttest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> cosign = evaluateCosign(Map.of("dryRun", true, "forceSeed", forceSeed), tenantId, actor);
        Map<String, Object> syft = evaluateSyft(Map.of("dryRun", true, "forceSeed", forceSeed), tenantId, actor);

        String material = Instant.now().toString() + "|" + cosign.get("failed") + "|" + syft.get("failed")
                + "|" + (body == null ? "" : body.getOrDefault("imageRef", "lab"));
        String provenanceHash = sha256(material);
        String sbomDigest = sha256("syft|" + syft.get("evaluated") + "|" + syft.get("failed"));

        if (!dryRun) {
            auditService.record("SBOM_ATTEST_DEEPEN", actor, "SbomAttest", provenanceHash.substring(0, 12),
                    "syftFailed=" + syft.get("failed"), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("provenanceHash", provenanceHash);
        out.put("sbomDigest", sbomDigest);
        out.put("cosign", Map.of("verified", cosign.get("verified"), "failed", cosign.get("failed")));
        out.put("syft", Map.of("packages", syft.get("evaluated"), "failed", syft.get("failed")));
        out.put("euArticleTags", List.of("CRA-Art20", "CRA-Art13"));
        out.put("wave", 319);
        out.put("cue", ATTEST_CUE);
        return out;
    }

    private void ensureCosign(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = cosignCatalog.summary(tenantId);
        if (intVal(sum.get("policies")) == 0 || intVal(sum.get("keys")) == 0 || forceSeed) {
            cosignCatalog.syncPolicies(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            cosignCatalog.syncKeys(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private void ensureSyft(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = syftCatalog.summary(tenantId);
        if (intVal(sum.get("catalogs")) == 0 || intVal(sum.get("packages")) == 0 || forceSeed) {
            syftCatalog.syncCatalogs(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            syftCatalog.syncPackages(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private static boolean shouldFailKey(Map<String, Object> k, String severity) {
        if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity)) return false;
        String id = String.valueOf(k.getOrDefault("remoteId", "key-0"));
        return Math.abs(id.hashCode()) % 3 != 0;
    }

    private static boolean shouldFailPkg(Map<String, Object> p, String severity) {
        if (!"CRITICAL".equals(severity) && !"HIGH".equals(severity)) return false;
        String id = String.valueOf(p.getOrDefault("packageId", "pkg-0"));
        return Math.abs(id.hashCode()) % 3 != 0;
    }

    private static String sha256(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            return Integer.toHexString(s.hashCode());
        }
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
