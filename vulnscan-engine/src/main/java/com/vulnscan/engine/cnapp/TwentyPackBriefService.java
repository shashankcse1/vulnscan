package com.vulnscan.engine.cnapp;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 24 — rollup catalog of all 20 Twenty Pack capabilities.
 */
@Service
public class TwentyPackBriefService {

    private final TwentyCloudService cloud;
    private final TwentyIdentityRuntimeService identityRuntime;
    private final TwentyAppSecService appSec;
    private final TwentyProgramService program;

    public TwentyPackBriefService(TwentyCloudService cloud,
                                  TwentyIdentityRuntimeService identityRuntime,
                                  TwentyAppSecService appSec,
                                  TwentyProgramService program) {
        this.cloud = cloud;
        this.identityRuntime = identityRuntime;
        this.appSec = appSec;
        this.program = program;
    }

    public Map<String, Object> brief(UUID tenantId) {
        List<Map<String, Object>> caps = new ArrayList<>();
        caps.add(cap(1, "PUBLIC_DB_NO_PRIVATE_LINK", "cloud", cloud.publicDbNoPrivateLink(3, tenantId)));
        caps.add(cap(2, "KMS_ROTATION_MISSING", "cloud", cloud.kmsKeyRotationMissing(3, tenantId)));
        caps.add(cap(3, "SHARED_PUBLIC_SNAPSHOTS", "cloud", cloud.sharedPublicSnapshots(3, tenantId)));
        caps.add(cap(4, "API_GW_WITHOUT_WAF", "cloud", cloud.apiGwWithoutWaf(3, tenantId)));
        caps.add(cap(5, "ASM_APPEARED_HIGH_RISK", "cloud", cloud.asmAppearedHighRisk(3, tenantId)));

        caps.add(cap(6, "IMDSV1_ENABLED", "identity", identityRuntime.imdsv1Enabled(3, tenantId)));
        caps.add(cap(7, "PODS_MISSING_WORKLOAD_IDENTITY", "identity", identityRuntime.podsMissingWorkloadIdentity(3, tenantId)));
        caps.add(cap(8, "EDR_AGENTS_OFFLINE_CRITICAL", "runtime", identityRuntime.edrAgentsOfflineCritical(3, tenantId)));
        caps.add(cap(9, "OPEN_INCIDENTS_NO_CAMPAIGN", "runtime", identityRuntime.openIncidentsNoCampaign(3, tenantId)));
        caps.add(cap(10, "HOST_VULN_CRITICAL_UNTICKETED", "runtime", identityRuntime.hostVulnCriticalUnticketed(3, tenantId)));

        caps.add(cap(11, "MALICIOUS_PACKAGE_BACKLOG", "appsec", appSec.maliciousPackageBacklog(3, tenantId)));
        caps.add(cap(12, "SCA_MISSING_FROM_SBOM", "appsec", appSec.scaPackageMissingFromSbom(3, tenantId)));
        caps.add(cap(13, "REPOS_HIGH_NO_OWNERS", "appsec", appSec.reposHighFindingsNoOwners(3, tenantId)));
        caps.add(cap(14, "IAST_LANG_COVERAGE_GAPS", "appsec", appSec.iastLangCoverageGaps(3, tenantId)));
        caps.add(cap(15, "SUPPRESSIONS_EXPIRING_UNTICKETED", "appsec", appSec.suppressionsExpiringUnticketed(3, tenantId)));

        caps.add(cap(16, "CAMPAIGNS_WITHOUT_TICKET", "program", program.campaignsWithoutTicket(3, tenantId)));
        caps.add(cap(17, "CAMPAIGN_FINDING_STATUS_DRIFT", "program", program.campaignFindingStatusDrift(3, tenantId)));
        caps.add(cap(18, "ASM_RISK_RISING", "program", program.asmRiskRisingSurfaces(3, tenantId)));
        caps.add(cap(19, "SCHEDULE_GAPS_HOT_REPOS", "program", program.scheduleGapsForHotRepos(3, tenantId)));
        caps.add(cap(20, "APPS_WITHOUT_OWNER_COVERAGE", "program", program.appsWithoutOwnerCoverage(3, tenantId)));

        int signalSum = caps.stream().mapToInt(c -> ((Number) c.getOrDefault("metric", 0)).intValue()).sum();
        List<String> recommendations = new ArrayList<>();
        for (Map<String, Object> c : caps) {
            if (((Number) c.getOrDefault("metric", 0)).intValue() <= 0) continue;
            if (recommendations.size() >= 8) break;
            recommendations.add("Review " + c.get("code") + " (" + c.get("metric") + " signals).");
        }
        if (recommendations.isEmpty()) {
            recommendations.add("Keep inventory enrich + ASM snapshots + EDR sync continuous; re-check Twenty Pack weekly.");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("generatedAt", Instant.now().toString());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("capabilityCount", caps.size());
        out.put("signalSum", signalSum);
        out.put("capabilities", caps);
        out.put("recommendations", recommendations);
        out.put("cue", "Twenty Pack brief — 20 control-plane capabilities (Wave 24); not Wiz/Falcon SaaS");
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
            case 1 -> "/cloud/public-db-no-private-link";
            case 2 -> "/cloud/kms-rotation-missing";
            case 3 -> "/cloud/shared-public-snapshots";
            case 4 -> "/cloud/api-gw-without-waf";
            case 5 -> "/cloud/asm-appeared-high-risk";
            case 6 -> "/identity/imdsv1-enabled";
            case 7 -> "/identity/pods-missing-workload-identity";
            case 8 -> "/runtime/edr-agents-offline-critical";
            case 9 -> "/runtime/open-incidents-no-campaign";
            case 10 -> "/runtime/host-vuln-critical-unticketed";
            case 11 -> "/appsec/malicious-package-backlog";
            case 12 -> "/appsec/sca-missing-from-sbom";
            case 13 -> "/appsec/repos-high-no-owners";
            case 14 -> "/appsec/iast-lang-coverage-gaps";
            case 15 -> "/appsec/suppressions-expiring-unticketed";
            case 16 -> "/program/campaigns-without-ticket";
            case 17 -> "/program/campaign-finding-status-drift";
            case 18 -> "/program/asm-risk-rising";
            case 19 -> "/program/schedule-gaps-hot-repos";
            case 20 -> "/program/apps-without-owner-coverage";
            default -> "/brief";
        };
    }
}
