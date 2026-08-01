package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.CnappQueryLimits;
import com.vulnscan.engine.cnapp.TwentyAppSecService;
import com.vulnscan.engine.cnapp.TwentyCloudService;
import com.vulnscan.engine.cnapp.TwentyIdentityRuntimeService;
import com.vulnscan.engine.cnapp.TwentyPackBriefService;
import com.vulnscan.engine.cnapp.TwentyProgramService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Wave 24 — Twenty Pack APIs (20 control-plane capabilities + brief).
 */
@RestController
@RequestMapping("/api/v1/cnapp/twenty")
public class CnappTwentyController {

    private final TwentyPackBriefService briefService;
    private final TwentyCloudService cloud;
    private final TwentyIdentityRuntimeService identityRuntime;
    private final TwentyAppSecService appSec;
    private final TwentyProgramService program;

    public CnappTwentyController(TwentyPackBriefService briefService,
                                 TwentyCloudService cloud,
                                 TwentyIdentityRuntimeService identityRuntime,
                                 TwentyAppSecService appSec,
                                 TwentyProgramService program) {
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

    @GetMapping("/cloud/public-db-no-private-link")
    public Map<String, Object> publicDbNoPrivateLink(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.publicDbNoPrivateLink(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/kms-rotation-missing")
    public Map<String, Object> kmsRotationMissing(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.kmsKeyRotationMissing(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/shared-public-snapshots")
    public Map<String, Object> sharedPublicSnapshots(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.sharedPublicSnapshots(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/api-gw-without-waf")
    public Map<String, Object> apiGwWithoutWaf(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.apiGwWithoutWaf(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/asm-appeared-high-risk")
    public Map<String, Object> asmAppearedHighRisk(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.asmAppearedHighRisk(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/identity/imdsv1-enabled")
    public Map<String, Object> imdsv1Enabled(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.imdsv1Enabled(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/identity/pods-missing-workload-identity")
    public Map<String, Object> podsMissingWorkloadIdentity(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.podsMissingWorkloadIdentity(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/edr-agents-offline-critical")
    public Map<String, Object> edrAgentsOfflineCritical(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.edrAgentsOfflineCritical(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/open-incidents-no-campaign")
    public Map<String, Object> openIncidentsNoCampaign(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.openIncidentsNoCampaign(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/host-vuln-critical-unticketed")
    public Map<String, Object> hostVulnCriticalUnticketed(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.hostVulnCriticalUnticketed(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/malicious-package-backlog")
    public Map<String, Object> maliciousPackageBacklog(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.maliciousPackageBacklog(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/sca-missing-from-sbom")
    public Map<String, Object> scaMissingFromSbom(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.scaPackageMissingFromSbom(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/repos-high-no-owners")
    public Map<String, Object> reposHighNoOwners(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.reposHighFindingsNoOwners(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/iast-lang-coverage-gaps")
    public Map<String, Object> iastLangCoverageGaps(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.iastLangCoverageGaps(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/suppressions-expiring-unticketed")
    public Map<String, Object> suppressionsExpiringUnticketed(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.suppressionsExpiringUnticketed(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/campaigns-without-ticket")
    public Map<String, Object> campaignsWithoutTicket(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.campaignsWithoutTicket(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/campaign-finding-status-drift")
    public Map<String, Object> campaignFindingStatusDrift(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.campaignFindingStatusDrift(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/asm-risk-rising")
    public Map<String, Object> asmRiskRising(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.asmRiskRisingSurfaces(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/schedule-gaps-hot-repos")
    public Map<String, Object> scheduleGapsHotRepos(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.scheduleGapsForHotRepos(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/apps-without-owner-coverage")
    public Map<String, Object> appsWithoutOwnerCoverage(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.appsWithoutOwnerCoverage(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }
}
