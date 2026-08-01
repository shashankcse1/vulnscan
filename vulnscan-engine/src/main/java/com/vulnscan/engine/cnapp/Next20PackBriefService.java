package com.vulnscan.engine.cnapp;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 25 — rollup catalog of Next-20 Pack capabilities.
 */
@Service
public class Next20PackBriefService {

    private final Next20CloudService cloud;
    private final Next20IdentityRuntimeService identityRuntime;
    private final Next20AppSecService appSec;
    private final Next20ProgramService program;

    public Next20PackBriefService(Next20CloudService cloud,
                                  Next20IdentityRuntimeService identityRuntime,
                                  Next20AppSecService appSec,
                                  Next20ProgramService program) {
        this.cloud = cloud;
        this.identityRuntime = identityRuntime;
        this.appSec = appSec;
        this.program = program;
    }

    public Map<String, Object> brief(UUID tenantId) {
        List<Map<String, Object>> caps = new ArrayList<>();
        caps.add(cap(1, "PUBLIC_LAMBDA_NO_AUTH", "cloud", cloud.publicLambdaNoAuth(3, tenantId)));
        caps.add(cap(2, "OPENSEARCH_PUBLIC", "cloud", cloud.openSearchPublic(3, tenantId)));
        caps.add(cap(3, "CROSS_ACCOUNT_TRUSTS", "cloud", cloud.crossAccountTrusts(3, tenantId)));
        caps.add(cap(4, "UNATTACHED_ELASTIC_IPS", "cloud", cloud.unattachedElasticIps(3, tenantId)));
        caps.add(cap(5, "STORAGE_VERSIONING_OFF", "cloud", cloud.storageVersioningOff(3, tenantId)));

        caps.add(cap(6, "ROOT_ACCOUNT_USAGE", "identity", identityRuntime.rootAccountUsageCues(3, tenantId)));
        caps.add(cap(7, "DORMANT_ADMIN_ROLES", "identity", identityRuntime.dormantAdminRoles(3, tenantId)));
        caps.add(cap(8, "FALCO_SHELL_SPAWN", "runtime", identityRuntime.falcoShellSpawn(3, tenantId)));
        caps.add(cap(9, "EDR_REDUCED_FUNCTIONALITY", "runtime", identityRuntime.edrReducedFunctionality(3, tenantId)));
        caps.add(cap(10, "IOC_UNCONTAINED_HOSTS", "runtime", identityRuntime.iocUncontainedHosts(3, tenantId)));

        caps.add(cap(11, "SECRETS_IN_IAC", "appsec", appSec.secretsInIac(3, tenantId)));
        caps.add(cap(12, "CVE_EPSS_HIGH_OPEN", "appsec", appSec.cveEpssHighOpen(3, tenantId)));
        caps.add(cap(13, "PROVENANCE_GAPS", "appsec", appSec.provenanceGaps(3, tenantId)));
        caps.add(cap(14, "STALE_SBOM_REEVAL", "appsec", appSec.staleSbomReeval(3, tenantId)));
        caps.add(cap(15, "WEB_APP_XSS_BACKLOG", "appsec", appSec.webAppXssBacklog(3, tenantId)));

        caps.add(cap(16, "COMPLIANCE_DRIFT_REGRESSIONS", "program", program.complianceDriftRegressions(3, tenantId)));
        caps.add(cap(17, "CAMPAIGNS_UNASSIGNED", "program", program.campaignsUnassigned(3, tenantId)));
        caps.add(cap(18, "FINDINGS_SLA_BREACHED", "program", program.findingsSlaBreached(3, tenantId)));
        caps.add(cap(19, "AUDIT_TICKET_SYNC_FAILURES", "program", program.auditTicketSyncFailures(3, tenantId)));
        caps.add(cap(20, "MULTI_TENANT_ORPHAN_FINDINGS", "program", program.multiTenantOrphanFindings(3, tenantId)));

        int signalSum = caps.stream().mapToInt(c -> ((Number) c.getOrDefault("metric", 0)).intValue()).sum();
        List<String> recommendations = new ArrayList<>();
        for (Map<String, Object> c : caps) {
            if (((Number) c.getOrDefault("metric", 0)).intValue() <= 0) continue;
            if (recommendations.size() >= 8) break;
            recommendations.add("Review " + c.get("code") + " (" + c.get("metric") + " signals).");
        }
        if (recommendations.isEmpty()) {
            recommendations.add("Keep inventory/EDR/runtime sync healthy; re-check Next-20 Pack weekly.");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("generatedAt", Instant.now().toString());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("capabilityCount", caps.size());
        out.put("signalSum", signalSum);
        out.put("capabilities", caps);
        out.put("recommendations", recommendations);
        out.put("cue", "Next-20 Pack brief — 20 more control-plane capabilities (Wave 25); not Wiz/Falcon SaaS");
        return out;
    }

    private static Map<String, Object> cap(int id, String code, String group, Map<String, Object> result) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("code", code);
        m.put("group", group);
        m.put("metric", result.getOrDefault("count", 0));
        m.put("path", pathFor(id));
        return m;
    }

    private static String pathFor(int id) {
        return switch (id) {
            case 1 -> "/cloud/public-lambda-no-auth";
            case 2 -> "/cloud/opensearch-public";
            case 3 -> "/cloud/cross-account-trusts";
            case 4 -> "/cloud/unattached-elastic-ips";
            case 5 -> "/cloud/storage-versioning-off";
            case 6 -> "/identity/root-account-usage";
            case 7 -> "/identity/dormant-admin-roles";
            case 8 -> "/runtime/falco-shell-spawn";
            case 9 -> "/runtime/edr-reduced-functionality";
            case 10 -> "/runtime/ioc-uncontained-hosts";
            case 11 -> "/appsec/secrets-in-iac";
            case 12 -> "/appsec/cve-epss-high-open";
            case 13 -> "/appsec/provenance-gaps";
            case 14 -> "/appsec/stale-sbom-reeval";
            case 15 -> "/appsec/web-app-xss-backlog";
            case 16 -> "/program/compliance-drift-regressions";
            case 17 -> "/program/campaigns-unassigned";
            case 18 -> "/program/findings-sla-breached";
            case 19 -> "/program/audit-ticket-sync-failures";
            case 20 -> "/program/multi-tenant-orphan-findings";
            default -> "/brief";
        };
    }
}
