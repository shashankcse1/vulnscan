package com.vulnscan.engine.cnapp;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * CISO / board executive brief — rolls up posture score, ASM, attack paths, VPR, identity,
 * AI-SPM, and CDR into one Wiz/Falcon-style dashboard payload for leadership readouts.
 */
@Service
public class ExecutiveBriefService {

    private final PostureScoreService postureScoreService;
    private final AttackSurfaceService attackSurfaceService;
    private final AttackPathRankerService attackPathRankerService;
    private final VulnPrioritizationService vulnPrioritizationService;
    private final IdentityRiskService identityRiskService;
    private final AiSpmService aiSpmService;
    private final CloudDetectionService cloudDetectionService;
    private final SecretBlastRadiusService secretBlastRadiusService;
    private final LateralMovementService lateralMovementService;
    private final ThreatIntelCorrelateService threatIntelCorrelateService;

    public ExecutiveBriefService(PostureScoreService postureScoreService,
                                 AttackSurfaceService attackSurfaceService,
                                 AttackPathRankerService attackPathRankerService,
                                 VulnPrioritizationService vulnPrioritizationService,
                                 IdentityRiskService identityRiskService,
                                 AiSpmService aiSpmService,
                                 CloudDetectionService cloudDetectionService,
                                 SecretBlastRadiusService secretBlastRadiusService,
                                 LateralMovementService lateralMovementService,
                                 ThreatIntelCorrelateService threatIntelCorrelateService) {
        this.postureScoreService = postureScoreService;
        this.attackSurfaceService = attackSurfaceService;
        this.attackPathRankerService = attackPathRankerService;
        this.vulnPrioritizationService = vulnPrioritizationService;
        this.identityRiskService = identityRiskService;
        this.aiSpmService = aiSpmService;
        this.cloudDetectionService = cloudDetectionService;
        this.secretBlastRadiusService = secretBlastRadiusService;
        this.lateralMovementService = lateralMovementService;
        this.threatIntelCorrelateService = threatIntelCorrelateService;
    }

    public Map<String, Object> brief(UUID tenantId) {
        Map<String, Object> score = postureScoreService.score(tenantId);
        Map<String, Object> asm = attackSurfaceService.exposure(10, tenantId);
        Map<String, Object> paths = attackPathRankerService.rankedPaths(5, tenantId);
        Map<String, Object> vulns = vulnPrioritizationService.prioritized(10, tenantId);
        Map<String, Object> identity = identityRiskService.risk(10, tenantId);
        Map<String, Object> ai = aiSpmService.summary(10, tenantId);
        Map<String, Object> cdr = cloudDetectionService.detections(10, tenantId);
        Map<String, Object> secrets = secretBlastRadiusService.blastRadius(10, tenantId);
        Map<String, Object> lateral = lateralMovementService.paths(5, tenantId);
        Map<String, Object> intel = threatIntelCorrelateService.matches(10, tenantId);

        List<Map<String, Object>> headlines = new ArrayList<>();
        headlines.add(headline("POSTURE", "Security score " + score.get("score") + " (" + score.get("grade") + ")",
                score.get("score")));
        headlines.add(headline("ASM", asm.get("internetFacing") + " internet-facing assets ("
                + asm.get("highRisk") + " high-risk)", asm.get("highRisk")));
        headlines.add(headline("VPR", vulns.get("kevCount") + " KEV / " + vulns.get("reachableCount")
                + " reachable in top sample", vulns.get("kevCount")));
        headlines.add(headline("IDENTITY", identity.get("unusedAdmin") + " unused admin-equivalent principals",
                identity.get("unusedAdmin")));
        headlines.add(headline("AI_SPM", ai.get("publicAi") + " public AI surfaces / "
                + ai.get("unauthenticatedHints") + " unauth hints", ai.get("publicAi")));
        headlines.add(headline("CDR", cdr.get("detectionCount") + " active detection cues",
                cdr.get("detectionCount")));
        headlines.add(headline("SECRETS", secrets.get("openSecretFindings") + " open secret findings / "
                + secrets.get("publicSecrets") + " public secret assets", secrets.get("openSecretFindings")));
        headlines.add(headline("LATERAL", lateral.get("count") + " lateral paths ("
                + lateral.get("reachableSensitive") + " reach sensitive)", lateral.get("count")));
        headlines.add(headline("THREAT_INTEL", intel.get("count") + " IOC matches against inventory/hosts",
                intel.get("count")));

        List<String> recommendations = new ArrayList<>();
        if (((Number) score.getOrDefault("openCritical", 0)).intValue() > 0) {
            recommendations.add("Remediate open CRITICAL findings before expanding cloud footprint.");
        }
        if (((Number) asm.getOrDefault("highRisk", 0)).intValue() > 0) {
            recommendations.add("Close admin ports on internet-facing assets (ASM high-risk).");
        }
        if (((Number) identity.getOrDefault("unusedAdmin", 0)).intValue() > 0) {
            recommendations.add("Revoke or right-size unused admin-equivalent identities.");
        }
        if (((Number) ai.getOrDefault("unauthenticatedHints", 0)).intValue() > 0) {
            recommendations.add("Enforce auth on AI/LLM endpoints (AI-SPM).");
        }
        if (((Number) intel.getOrDefault("count", 0)).intValue() > 0) {
            recommendations.add("Triage IOC matches from EDR threat intel against live assets.");
        }
        if (recommendations.isEmpty()) {
            recommendations.add("Maintain continuous inventory enrich + EDR sync; re-check posture weekly.");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("generatedAt", Instant.now().toString());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("postureScore", score.get("score"));
        out.put("grade", score.get("grade"));
        out.put("headlines", headlines);
        out.put("recommendations", recommendations);
        out.put("posture", score);
        out.put("attackSurface", Map.of(
                "internetFacing", asm.get("internetFacing"),
                "highRisk", asm.get("highRisk"),
                "top", asm.get("surfaces")));
        out.put("topAttackPaths", paths.get("paths") != null ? paths.get("paths") : paths.get("attackPaths"));
        out.put("topVulnerabilities", vulns.get("vulnerabilities"));
        out.put("topIdentities", identity.get("identities"));
        out.put("aiSpm", Map.of(
                "aiAssets", ai.get("aiAssets"),
                "publicAi", ai.get("publicAi"),
                "unauthenticatedHints", ai.get("unauthenticatedHints")));
        out.put("detections", cdr.get("detections"));
        out.put("secretBlast", Map.of(
                "secretAssets", secrets.get("secretAssets"),
                "openSecretFindings", secrets.get("openSecretFindings"),
                "publicSecrets", secrets.get("publicSecrets")));
        out.put("lateralMovement", Map.of(
                "count", lateral.get("count"),
                "reachableSensitive", lateral.get("reachableSensitive")));
        out.put("threatIntel", Map.of(
                "iocCount", intel.get("iocCount"),
                "matches", intel.get("count")));
        out.put("cue", "Executive brief rollup of 10 Wiz/Falcon-inspired control-plane capabilities");
        return out;
    }

    private static Map<String, Object> headline(String area, String text, Object metric) {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("area", area);
        h.put("text", text);
        h.put("metric", metric);
        return h;
    }
}
