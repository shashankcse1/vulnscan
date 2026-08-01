package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.CnappQueryLimits;
import com.vulnscan.engine.cnapp.FortyAppSecService;
import com.vulnscan.engine.cnapp.FortyCloudService;
import com.vulnscan.engine.cnapp.FortyIdentityRuntimeService;
import com.vulnscan.engine.cnapp.FortyPackBriefService;
import com.vulnscan.engine.cnapp.FortyProgramService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Wave 19 — Forty Pack APIs (40 control-plane capabilities + brief).
 */
@RestController
@RequestMapping("/api/v1/cnapp/forty")
public class CnappFortyController {

    private final FortyPackBriefService briefService;
    private final FortyCloudService cloud;
    private final FortyIdentityRuntimeService identityRuntime;
    private final FortyAppSecService appSec;
    private final FortyProgramService program;

    public CnappFortyController(FortyPackBriefService briefService,
                                FortyCloudService cloud,
                                FortyIdentityRuntimeService identityRuntime,
                                FortyAppSecService appSec,
                                FortyProgramService program) {
        this.briefService = briefService;
        this.cloud = cloud;
        this.identityRuntime = identityRuntime;
        this.appSec = appSec;
        this.program = program;
    }

    @GetMapping("/brief")
    public Map<String, Object> brief() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return briefService.brief(AuthContext.tenantId());
    }

    // --- cloud 1–10 ---
    @GetMapping("/cloud/public-storage-no-logging")
    public Map<String, Object> publicStorageNoLogging(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.publicStorageNoLogging(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/unencrypted-volumes")
    public Map<String, Object> unencryptedVolumes(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.unencryptedVolumes(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/open-security-groups")
    public Map<String, Object> openSecurityGroups(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.openSecurityGroups(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/stale-public-ips")
    public Map<String, Object> stalePublicIps(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.stalePublicIps(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/abandoned-load-balancers")
    public Map<String, Object> abandonedLoadBalancers(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.abandonedLoadBalancers(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/wildcard-iam")
    public Map<String, Object> wildcardIam(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.wildcardIam(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/replication-gaps")
    public Map<String, Object> replicationGaps(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.replicationGaps(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/subdomain-takeover")
    public Map<String, Object> subdomainTakeover(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.subdomainTakeoverRisk(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/unused-nat")
    public Map<String, Object> unusedNat(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.unusedNatGateways(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/audit-log-gaps")
    public Map<String, Object> auditLogGaps(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.auditLogCoverageGaps(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    // --- identity/runtime 11–20 ---
    @GetMapping("/identity/break-glass-keys")
    public Map<String, Object> breakGlassKeys(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.breakGlassKeys(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/identity/mfa-absent-admins")
    public Map<String, Object> mfaAbsentAdmins(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.mfaAbsentAdmins(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/identity/external-idp-trusts")
    public Map<String, Object> externalIdpTrusts(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.externalIdpTrusts(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/identity/sa-key-rotation")
    public Map<String, Object> saKeyRotation(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.saKeyRotationOverdue(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/privileged-pod-escape")
    public Map<String, Object> privilegedPodEscape(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.privilegedPodEscape(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/falco-privileged")
    public Map<String, Object> falcoPrivileged(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.falcoPrivilegedJoins(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/lateral-admin-ports")
    public Map<String, Object> lateralAdminPorts(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.lateralAdminPorts(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/osquery-persistence")
    public Map<String, Object> osqueryPersistence(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.osqueryPersistence(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/edr-isolation")
    public Map<String, Object> edrIsolation(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.edrIsolationCandidates(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/beaconing-alerts")
    public Map<String, Object> beaconingAlerts(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.beaconingAlerts(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    // --- appsec 21–30 ---
    @GetMapping("/appsec/public-secrets")
    public Map<String, Object> publicSecrets(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.publicSecrets(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/dependency-confusion")
    public Map<String, Object> dependencyConfusion(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.dependencyConfusion(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/unsigned-images")
    public Map<String, Object> unsignedImages(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.unsignedImages(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/missing-sboms")
    public Map<String, Object> missingSboms(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.missingSboms(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/reachable-kev-no-ticket")
    public Map<String, Object> reachableKevNoTicket(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.reachableKevNoTicket(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/license-violations")
    public Map<String, Object> licenseViolations(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.licenseViolations(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/iac-without-owner")
    public Map<String, Object> iacWithoutOwner(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.iacWithoutOwner(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/public-sast")
    public Map<String, Object> publicSast(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.publicSastHotspots(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/mobile-firmware")
    public Map<String, Object> mobileFirmware(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.mobileFirmwareBacklog(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/iast-without-campaign")
    public Map<String, Object> iastWithoutCampaign(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.iastWithoutCampaign(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    // --- program 31–40 ---
    @GetMapping("/program/sla-unassigned")
    public Map<String, Object> slaUnassigned(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.slaBreachedUnassigned(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/stuck-campaigns")
    public Map<String, Object> stuckCampaigns(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.stuckCampaigns(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/duplicate-clusters")
    public Map<String, Object> duplicateClusters(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.duplicateClusters(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/accepted-review-due")
    public Map<String, Object> acceptedReviewDue(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.acceptedRiskReviewDue(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/compliance-unlinked")
    public Map<String, Object> complianceUnlinked(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.complianceFailsUnlinked(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/tenant-coverage")
    public Map<String, Object> tenantCoverage(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.tenantCoverageGaps(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/audit-anomalies")
    public Map<String, Object> auditAnomalies(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.auditAnomalies(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/webhook-gaps")
    public Map<String, Object> webhookGaps(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.webhookGaps(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/board-narratives")
    public Map<String, Object> boardNarratives(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.boardNarratives(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/next-best-actions")
    public Map<String, Object> nextBestActions(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.nextBestActions(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }
}
