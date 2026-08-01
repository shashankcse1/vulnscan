package com.vulnscan.engine.cnapp;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Wave 26 — Plus-20 Pack brief catalog. */
@Service
public class Plus20PackBriefService {

    private final Plus20CloudService cloud;
    private final Plus20IdentityRuntimeService identityRuntime;
    private final Plus20AppSecService appSec;
    private final Plus20ProgramService program;

    public Plus20PackBriefService(Plus20CloudService cloud,
                                  Plus20IdentityRuntimeService identityRuntime,
                                  Plus20AppSecService appSec,
                                  Plus20ProgramService program) {
        this.cloud = cloud;
        this.identityRuntime = identityRuntime;
        this.appSec = appSec;
        this.program = program;
    }

    public Map<String, Object> brief(UUID tenantId) {
        List<Map<String, Object>> caps = new ArrayList<>();
        caps.add(cap(1, "PUBLIC_MESSAGE_BROKERS", "cloud", cloud.publicMessageBrokers(3, tenantId)));
        caps.add(cap(2, "DEFAULT_VPC_RESOURCES", "cloud", cloud.defaultVpcResources(3, tenantId)));
        caps.add(cap(3, "TRAIL_NOT_MULTI_REGION", "cloud", cloud.trailNotMultiRegion(3, tenantId)));
        caps.add(cap(4, "BACKUP_VAULT_GAPS", "cloud", cloud.backupVaultGaps(3, tenantId)));
        caps.add(cap(5, "LB_ADMIN_PORTS_NO_WAF", "cloud", cloud.lbAdminPortsNoWaf(3, tenantId)));

        caps.add(cap(6, "WEAK_PASSWORD_POLICY", "identity", identityRuntime.weakPasswordPolicy(3, tenantId)));
        caps.add(cap(7, "K8S_SA_WILDCARD", "identity", identityRuntime.k8sSaWildcard(3, tenantId)));
        caps.add(cap(8, "EDR_POLICY_DISABLED", "runtime", identityRuntime.edrPolicyDisabled(3, tenantId)));
        caps.add(cap(9, "EDR_POLICY_ZERO_HOSTS", "runtime", identityRuntime.edrPolicyZeroHosts(3, tenantId)));
        caps.add(cap(10, "OSQUERY_RISKY_LISTENERS", "runtime", identityRuntime.osqueryRiskyListeners(3, tenantId)));

        caps.add(cap(11, "CONTAINER_ROOT_USER", "appsec", appSec.containerRootUser(3, tenantId)));
        caps.add(cap(12, "SECRET_ROTATION_OVERDUE", "appsec", appSec.secretRotationOverdue(3, tenantId)));
        caps.add(cap(13, "FAILED_SCANS_BACKLOG", "appsec", appSec.failedScansBacklog(3, tenantId)));
        caps.add(cap(14, "DUPLICATE_OPEN_FINGERPRINTS", "appsec", appSec.duplicateOpenFingerprints(3, tenantId)));
        caps.add(cap(15, "ENGINE_FALLBACK_HEAVY", "appsec", appSec.engineFallbackHeavy(3, tenantId)));

        caps.add(cap(16, "CAMPAIGNS_OVERDUE", "program", program.campaignsOverdue(3, tenantId)));
        caps.add(cap(17, "HIGH_RISK_APPLICATIONS", "program", program.highRiskApplications(3, tenantId)));
        caps.add(cap(18, "SCHEDULES_NEVER_RUN", "program", program.schedulesNeverRun(3, tenantId)));
        caps.add(cap(19, "REPOS_NEVER_SCANNED", "program", program.reposNeverScanned(3, tenantId)));
        caps.add(cap(20, "TICKETED_CAMPAIGNS_STALE", "program", program.ticketedCampaignsStale(3, tenantId)));

        int signalSum = caps.stream().mapToInt(c -> ((Number) c.getOrDefault("metric", 0)).intValue()).sum();
        List<String> recommendations = new ArrayList<>();
        for (Map<String, Object> c : caps) {
            if (((Number) c.getOrDefault("metric", 0)).intValue() <= 0) continue;
            if (recommendations.size() >= 8) break;
            recommendations.add("Review " + c.get("code") + " (" + c.get("metric") + " signals).");
        }
        if (recommendations.isEmpty()) {
            recommendations.add("Keep inventory/EDR/schedules healthy; re-check Plus-20 Pack weekly.");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("generatedAt", Instant.now().toString());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("capabilityCount", caps.size());
        out.put("signalSum", signalSum);
        out.put("capabilities", caps);
        out.put("recommendations", recommendations);
        out.put("cue", "Plus-20 Pack brief — 20 more control-plane capabilities (Wave 26); not Wiz/Falcon SaaS");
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
            case 1 -> "/cloud/public-message-brokers";
            case 2 -> "/cloud/default-vpc-resources";
            case 3 -> "/cloud/trail-not-multi-region";
            case 4 -> "/cloud/backup-vault-gaps";
            case 5 -> "/cloud/lb-admin-ports-no-waf";
            case 6 -> "/identity/weak-password-policy";
            case 7 -> "/identity/k8s-sa-wildcard";
            case 8 -> "/runtime/edr-policy-disabled";
            case 9 -> "/runtime/edr-policy-zero-hosts";
            case 10 -> "/runtime/osquery-risky-listeners";
            case 11 -> "/appsec/container-root-user";
            case 12 -> "/appsec/secret-rotation-overdue";
            case 13 -> "/appsec/failed-scans-backlog";
            case 14 -> "/appsec/duplicate-open-fingerprints";
            case 15 -> "/appsec/engine-fallback-heavy";
            case 16 -> "/program/campaigns-overdue";
            case 17 -> "/program/high-risk-applications";
            case 18 -> "/program/schedules-never-run";
            case 19 -> "/program/repos-never-scanned";
            case 20 -> "/program/ticketed-campaigns-stale";
            default -> "/brief";
        };
    }
}
