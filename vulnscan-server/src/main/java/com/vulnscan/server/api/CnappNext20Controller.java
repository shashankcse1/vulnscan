package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.CnappQueryLimits;
import com.vulnscan.engine.cnapp.Next20AppSecService;
import com.vulnscan.engine.cnapp.Next20CloudService;
import com.vulnscan.engine.cnapp.Next20IdentityRuntimeService;
import com.vulnscan.engine.cnapp.Next20PackBriefService;
import com.vulnscan.engine.cnapp.Next20ProgramService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Wave 25 — Next-20 Pack APIs (20 additional control-plane capabilities + brief).
 */
@RestController
@RequestMapping("/api/v1/cnapp/next20")
public class CnappNext20Controller {

    private final Next20PackBriefService briefService;
    private final Next20CloudService cloud;
    private final Next20IdentityRuntimeService identityRuntime;
    private final Next20AppSecService appSec;
    private final Next20ProgramService program;

    public CnappNext20Controller(Next20PackBriefService briefService,
                                 Next20CloudService cloud,
                                 Next20IdentityRuntimeService identityRuntime,
                                 Next20AppSecService appSec,
                                 Next20ProgramService program) {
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

    @GetMapping("/cloud/public-lambda-no-auth")
    public Map<String, Object> publicLambdaNoAuth(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.publicLambdaNoAuth(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/opensearch-public")
    public Map<String, Object> openSearchPublic(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.openSearchPublic(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/cross-account-trusts")
    public Map<String, Object> crossAccountTrusts(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.crossAccountTrusts(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/unattached-elastic-ips")
    public Map<String, Object> unattachedElasticIps(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.unattachedElasticIps(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cloud/storage-versioning-off")
    public Map<String, Object> storageVersioningOff(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return cloud.storageVersioningOff(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/identity/root-account-usage")
    public Map<String, Object> rootAccountUsage(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.rootAccountUsageCues(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/identity/dormant-admin-roles")
    public Map<String, Object> dormantAdminRoles(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.dormantAdminRoles(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/falco-shell-spawn")
    public Map<String, Object> falcoShellSpawn(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.falcoShellSpawn(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/edr-reduced-functionality")
    public Map<String, Object> edrReducedFunctionality(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.edrReducedFunctionality(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/ioc-uncontained-hosts")
    public Map<String, Object> iocUncontainedHosts(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return identityRuntime.iocUncontainedHosts(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/secrets-in-iac")
    public Map<String, Object> secretsInIac(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.secretsInIac(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/cve-epss-high-open")
    public Map<String, Object> cveEpssHighOpen(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.cveEpssHighOpen(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/provenance-gaps")
    public Map<String, Object> provenanceGaps(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.provenanceGaps(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/stale-sbom-reeval")
    public Map<String, Object> staleSbomReeval(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.staleSbomReeval(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/appsec/web-app-xss-backlog")
    public Map<String, Object> webAppXssBacklog(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appSec.webAppXssBacklog(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/compliance-drift-regressions")
    public Map<String, Object> complianceDriftRegressions(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.complianceDriftRegressions(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/campaigns-unassigned")
    public Map<String, Object> campaignsUnassigned(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.campaignsUnassigned(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/findings-sla-breached")
    public Map<String, Object> findingsSlaBreached(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.findingsSlaBreached(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/audit-ticket-sync-failures")
    public Map<String, Object> auditTicketSyncFailures(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.auditTicketSyncFailures(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/program/multi-tenant-orphan-findings")
    public Map<String, Object> multiTenantOrphanFindings(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return program.multiTenantOrphanFindings(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }
}
