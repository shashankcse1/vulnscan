package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.CnappQueryLimits;
import com.vulnscan.engine.cnapp.Plus20AppSecService;
import com.vulnscan.engine.cnapp.Plus20CloudService;
import com.vulnscan.engine.cnapp.Plus20IdentityRuntimeService;
import com.vulnscan.engine.cnapp.Plus20PackBriefService;
import com.vulnscan.engine.cnapp.Plus20ProgramService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Wave 26 — Plus-20 Pack APIs. */
@RestController
@RequestMapping("/api/v1/cnapp/plus20")
public class CnappPlus20Controller {

    private final Plus20PackBriefService briefService;
    private final Plus20CloudService cloud;
    private final Plus20IdentityRuntimeService identityRuntime;
    private final Plus20AppSecService appSec;
    private final Plus20ProgramService program;

    public CnappPlus20Controller(Plus20PackBriefService briefService,
                                 Plus20CloudService cloud,
                                 Plus20IdentityRuntimeService identityRuntime,
                                 Plus20AppSecService appSec,
                                 Plus20ProgramService program) {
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

    @GetMapping("/cloud/public-message-brokers")
    public Map<String, Object> publicMessageBrokers(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.publicMessageBrokers(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/default-vpc-resources")
    public Map<String, Object> defaultVpcResources(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.defaultVpcResources(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/trail-not-multi-region")
    public Map<String, Object> trailNotMultiRegion(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.trailNotMultiRegion(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/backup-vault-gaps")
    public Map<String, Object> backupVaultGaps(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.backupVaultGaps(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/lb-admin-ports-no-waf")
    public Map<String, Object> lbAdminPortsNoWaf(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.lbAdminPortsNoWaf(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/identity/weak-password-policy")
    public Map<String, Object> weakPasswordPolicy(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.weakPasswordPolicy(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/identity/k8s-sa-wildcard")
    public Map<String, Object> k8sSaWildcard(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.k8sSaWildcard(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/edr-policy-disabled")
    public Map<String, Object> edrPolicyDisabled(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.edrPolicyDisabled(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/edr-policy-zero-hosts")
    public Map<String, Object> edrPolicyZeroHosts(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.edrPolicyZeroHosts(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/osquery-risky-listeners")
    public Map<String, Object> osqueryRiskyListeners(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.osqueryRiskyListeners(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/container-root-user")
    public Map<String, Object> containerRootUser(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.containerRootUser(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/secret-rotation-overdue")
    public Map<String, Object> secretRotationOverdue(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.secretRotationOverdue(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/failed-scans-backlog")
    public Map<String, Object> failedScansBacklog(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.failedScansBacklog(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/duplicate-open-fingerprints")
    public Map<String, Object> duplicateOpenFingerprints(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.duplicateOpenFingerprints(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/engine-fallback-heavy")
    public Map<String, Object> engineFallbackHeavy(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.engineFallbackHeavy(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/campaigns-overdue")
    public Map<String, Object> campaignsOverdue(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.campaignsOverdue(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/high-risk-applications")
    public Map<String, Object> highRiskApplications(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.highRiskApplications(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/schedules-never-run")
    public Map<String, Object> schedulesNeverRun(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.schedulesNeverRun(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/repos-never-scanned")
    public Map<String, Object> reposNeverScanned(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.reposNeverScanned(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/ticketed-campaigns-stale")
    public Map<String, Object> ticketedCampaignsStale(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.ticketedCampaignsStale(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }
}
