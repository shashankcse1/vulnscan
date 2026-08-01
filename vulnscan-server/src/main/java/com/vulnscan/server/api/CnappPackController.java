package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.AdvancedPackBriefService;
import com.vulnscan.engine.cnapp.CnappQueryLimits;
import com.vulnscan.engine.cnapp.HygienePostureService;
import com.vulnscan.engine.cnapp.IdentityWorkloadService;
import com.vulnscan.engine.cnapp.NetworkDataPostureService;
import com.vulnscan.engine.cnapp.ProgramIntelligenceService;
import com.vulnscan.engine.policy.AssignRuleService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Advanced Wiz/Falcon competitive pack (20+ control-plane capabilities).
 * Honest scope: inventory / findings / EDR correlation — not proprietary sensors or SaaS parity.
 */
@RestController
@RequestMapping("/api/v1/cnapp")
public class CnappPackController {

    private final HygienePostureService hygiene;
    private final NetworkDataPostureService networkData;
    private final IdentityWorkloadService identityWorkload;
    private final ProgramIntelligenceService program;
    private final AdvancedPackBriefService advancedBrief;
    private final AssignRuleService assignRuleService;

    public CnappPackController(HygienePostureService hygiene,
                               NetworkDataPostureService networkData,
                               IdentityWorkloadService identityWorkload,
                               ProgramIntelligenceService program,
                               AdvancedPackBriefService advancedBrief,
                               AssignRuleService assignRuleService) {
        this.hygiene = hygiene;
        this.networkData = networkData;
        this.identityWorkload = identityWorkload;
        this.program = program;
        this.advancedBrief = advancedBrief;
        this.assignRuleService = assignRuleService;
    }

    @GetMapping("/advanced/brief")
    public Map<String, Object> advancedBrief() {
        return advancedBrief.brief(AuthContext.tenantId());
    }

    // --- Hygiene (1–5) ---
    @GetMapping("/hygiene/stale-assets")
    public Map<String, Object> staleAssets(@RequestParam(defaultValue = "30") int days,
                                           @RequestParam(defaultValue = "25") int limit) {
        return hygiene.staleAssets(days, CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/hygiene/shadow-it")
    public Map<String, Object> shadowIt(@RequestParam(defaultValue = "25") int limit) {
        return hygiene.shadowIt(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/hygiene/sensor-health")
    public Map<String, Object> sensorHealth(@RequestParam(defaultValue = "25") int limit) {
        return hygiene.sensorHealth(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/hygiene/policy-coverage")
    public Map<String, Object> policyCoverage(@RequestParam(defaultValue = "25") int limit) {
        return hygiene.policyCoverage(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/hygiene/multi-cloud")
    public Map<String, Object> multiCloud() {
        return hygiene.multiCloudComparison(AuthContext.tenantId());
    }

    // --- Network / data (6–10) ---
    @GetMapping("/network/segmentation")
    public Map<String, Object> networkSegmentation(@RequestParam(defaultValue = "25") int limit) {
        return networkData.networkSegmentation(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/network/encryption")
    public Map<String, Object> encryption(@RequestParam(defaultValue = "25") int limit) {
        return networkData.encryptionPosture(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/network/backup")
    public Map<String, Object> backup(@RequestParam(defaultValue = "25") int limit) {
        return networkData.backupResilience(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/network/exfiltration")
    public Map<String, Object> exfiltration(@RequestParam(defaultValue = "25") int limit) {
        return networkData.dataExfiltrationPaths(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/network/recent-exposure")
    public Map<String, Object> recentExposure(@RequestParam(defaultValue = "14") int days,
                                              @RequestParam(defaultValue = "25") int limit) {
        return networkData.internetExposureRecent(days, CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    // --- Identity / workload (11–15) ---
    @GetMapping("/identity/privilege-escalation")
    public Map<String, Object> privilegeEscalation(@RequestParam(defaultValue = "25") int limit) {
        return identityWorkload.privilegeEscalation(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/identity/cross-account")
    public Map<String, Object> crossAccount(@RequestParam(defaultValue = "25") int limit) {
        return identityWorkload.crossAccountTrusts(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/identity/orphaned")
    public Map<String, Object> orphaned(@RequestParam(defaultValue = "25") int limit) {
        return identityWorkload.orphanedIdentities(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/workload/container-escape")
    public Map<String, Object> containerEscape(@RequestParam(defaultValue = "25") int limit) {
        return identityWorkload.containerEscapeRisk(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/workload/k8s-admission")
    public Map<String, Object> k8sAdmission(@RequestParam(defaultValue = "25") int limit) {
        return identityWorkload.k8sAdmissionGaps(limit, AuthContext.tenantId());
    }

    // --- Program intelligence (16–24) ---
    @GetMapping("/program/campaigns")
    public Map<String, Object> campaigns(@RequestParam(defaultValue = "25") int limit) {
        return program.remediationCampaigns(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/mttr")
    public Map<String, Object> mttr() {
        return program.mttrTrend(AuthContext.tenantId());
    }

    @GetMapping("/program/clusters")
    public Map<String, Object> clusters(@RequestParam(defaultValue = "25") int limit) {
        return program.findingClusters(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/auto-triage")
    public Map<String, Object> autoTriage(@RequestParam(defaultValue = "25") int limit) {
        return program.autoTriage(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    /** Wave 38 — apply assign rules (dry-run default). */
    @PostMapping("/program/auto-triage/apply")
    public Map<String, Object> autoTriageApply(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return assignRuleService.apply(body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/program/heatmap")
    public Map<String, Object> heatmap() {
        return program.criticalityHeatmap(AuthContext.tenantId());
    }

    @GetMapping("/program/toxic-feed")
    public Map<String, Object> toxicFeed(@RequestParam(defaultValue = "25") int limit) {
        return program.toxicComboFeed(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/supply-chain")
    public Map<String, Object> supplyChain(@RequestParam(defaultValue = "25") int limit) {
        return program.supplyChainRisk(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/compliance-drift")
    public Map<String, Object> complianceDrift() {
        return program.complianceDrift(AuthContext.tenantId());
    }

    @GetMapping("/program/webhook-preview")
    public Map<String, Object> webhookPreview(@RequestParam(defaultValue = "25") int limit) {
        return program.webhookAlertPreview(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }
}
