package com.vulnscan.engine.cnapp;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 19 — rollup catalog of all 40 Forty Pack capabilities.
 */
@Service
public class FortyPackBriefService {

    private final FortyCloudService cloud;
    private final FortyIdentityRuntimeService identityRuntime;
    private final FortyAppSecService appSec;
    private final FortyProgramService program;

    public FortyPackBriefService(FortyCloudService cloud,
                                 FortyIdentityRuntimeService identityRuntime,
                                 FortyAppSecService appSec,
                                 FortyProgramService program) {
        this.cloud = cloud;
        this.identityRuntime = identityRuntime;
        this.appSec = appSec;
        this.program = program;
    }

    public Map<String, Object> brief(UUID tenantId) {
        List<Map<String, Object>> caps = new ArrayList<>();
        caps.add(cap(1, "PUBLIC_STORAGE_NO_LOGGING", "cloud", cloud.publicStorageNoLogging(3, tenantId)));
        caps.add(cap(2, "UNENCRYPTED_VOLUMES", "cloud", cloud.unencryptedVolumes(3, tenantId)));
        caps.add(cap(3, "OPEN_SECURITY_GROUPS", "cloud", cloud.openSecurityGroups(3, tenantId)));
        caps.add(cap(4, "STALE_PUBLIC_IPS", "cloud", cloud.stalePublicIps(3, tenantId)));
        caps.add(cap(5, "ABANDONED_LOAD_BALANCERS", "cloud", cloud.abandonedLoadBalancers(3, tenantId)));
        caps.add(cap(6, "WILDCARD_IAM", "cloud", cloud.wildcardIam(3, tenantId)));
        caps.add(cap(7, "REPLICATION_GAPS", "cloud", cloud.replicationGaps(3, tenantId)));
        caps.add(cap(8, "SUBDOMAIN_TAKEOVER", "cloud", cloud.subdomainTakeoverRisk(3, tenantId)));
        caps.add(cap(9, "UNUSED_NAT", "cloud", cloud.unusedNatGateways(3, tenantId)));
        caps.add(cap(10, "AUDIT_LOG_GAPS", "cloud", cloud.auditLogCoverageGaps(3, tenantId)));

        caps.add(cap(11, "BREAK_GLASS_KEYS", "identity", identityRuntime.breakGlassKeys(3, tenantId)));
        caps.add(cap(12, "MFA_ABSENT_ADMINS", "identity", identityRuntime.mfaAbsentAdmins(3, tenantId)));
        caps.add(cap(13, "EXTERNAL_IDP_TRUSTS", "identity", identityRuntime.externalIdpTrusts(3, tenantId)));
        caps.add(cap(14, "SA_KEY_ROTATION", "identity", identityRuntime.saKeyRotationOverdue(3, tenantId)));
        caps.add(cap(15, "PRIVILEGED_POD_ESCAPE", "runtime", identityRuntime.privilegedPodEscape(3, tenantId)));
        caps.add(cap(16, "FALCO_PRIVILEGED", "runtime", identityRuntime.falcoPrivilegedJoins(3, tenantId)));
        caps.add(cap(17, "LATERAL_ADMIN_PORTS", "runtime", identityRuntime.lateralAdminPorts(3, tenantId)));
        caps.add(cap(18, "OSQUERY_PERSISTENCE", "runtime", identityRuntime.osqueryPersistence(3, tenantId)));
        caps.add(cap(19, "EDR_ISOLATION", "runtime", identityRuntime.edrIsolationCandidates(3, tenantId)));
        caps.add(cap(20, "BEACONING_ALERTS", "runtime", identityRuntime.beaconingAlerts(3, tenantId)));

        caps.add(cap(21, "PUBLIC_SECRETS", "appsec", appSec.publicSecrets(3, tenantId)));
        caps.add(cap(22, "DEPENDENCY_CONFUSION", "appsec", appSec.dependencyConfusion(3, tenantId)));
        caps.add(cap(23, "UNSIGNED_IMAGES", "appsec", appSec.unsignedImages(3, tenantId)));
        caps.add(cap(24, "MISSING_SBOMS", "appsec", appSec.missingSboms(3, tenantId)));
        caps.add(cap(25, "REACHABLE_KEV_NO_TICKET", "appsec", appSec.reachableKevNoTicket(3, tenantId)));
        caps.add(cap(26, "LICENSE_VIOLATIONS", "appsec", appSec.licenseViolations(3, tenantId)));
        caps.add(cap(27, "IAC_WITHOUT_OWNER", "appsec", appSec.iacWithoutOwner(3, tenantId)));
        caps.add(cap(28, "PUBLIC_SAST", "appsec", appSec.publicSastHotspots(3, tenantId)));
        caps.add(cap(29, "MOBILE_FIRMWARE", "appsec", appSec.mobileFirmwareBacklog(3, tenantId)));
        caps.add(cap(30, "IAST_WITHOUT_CAMPAIGN", "appsec", appSec.iastWithoutCampaign(3, tenantId)));

        caps.add(cap(31, "SLA_UNASSIGNED", "program", program.slaBreachedUnassigned(3, tenantId)));
        caps.add(cap(32, "STUCK_CAMPAIGNS", "program", program.stuckCampaigns(3, tenantId)));
        caps.add(cap(33, "DUPLICATE_CLUSTERS", "program", program.duplicateClusters(3, tenantId)));
        caps.add(cap(34, "ACCEPTED_REVIEW_DUE", "program", program.acceptedRiskReviewDue(3, tenantId)));
        caps.add(cap(35, "COMPLIANCE_UNLINKED", "program", program.complianceFailsUnlinked(3, tenantId)));
        caps.add(cap(36, "TENANT_COVERAGE", "program", program.tenantCoverageGaps(3, tenantId)));
        caps.add(cap(37, "AUDIT_ANOMALIES", "program", program.auditAnomalies(3, tenantId)));
        caps.add(cap(38, "WEBHOOK_GAPS", "program", program.webhookGaps(3, tenantId)));
        caps.add(cap(39, "BOARD_NARRATIVES", "program", program.boardNarratives(3, tenantId)));
        caps.add(cap(40, "NEXT_BEST_ACTIONS", "program", program.nextBestActions(3, tenantId)));

        int signalSum = caps.stream().mapToInt(c -> ((Number) c.getOrDefault("metric", 0)).intValue()).sum();
        List<String> recommendations = new ArrayList<>();
        for (Map<String, Object> c : caps) {
            if (((Number) c.getOrDefault("metric", 0)).intValue() <= 0) continue;
            if (recommendations.size() >= 8) break;
            recommendations.add("Review " + c.get("code") + " (" + c.get("metric") + " signals).");
        }
        if (recommendations.isEmpty()) {
            recommendations.add("Keep inventory enrich + EDR/runtime sync continuous; re-check Forty Pack weekly.");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("generatedAt", Instant.now().toString());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("capabilityCount", caps.size());
        out.put("signalSum", signalSum);
        out.put("capabilities", caps);
        out.put("recommendations", recommendations);
        out.put("cue", "Forty Pack brief — 40 control-plane capabilities over inventory/findings/EDR/runtime (not Wiz/Falcon SaaS)");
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
            case 1 -> "/cloud/public-storage-no-logging";
            case 2 -> "/cloud/unencrypted-volumes";
            case 3 -> "/cloud/open-security-groups";
            case 4 -> "/cloud/stale-public-ips";
            case 5 -> "/cloud/abandoned-load-balancers";
            case 6 -> "/cloud/wildcard-iam";
            case 7 -> "/cloud/replication-gaps";
            case 8 -> "/cloud/subdomain-takeover";
            case 9 -> "/cloud/unused-nat";
            case 10 -> "/cloud/audit-log-gaps";
            case 11 -> "/identity/break-glass-keys";
            case 12 -> "/identity/mfa-absent-admins";
            case 13 -> "/identity/external-idp-trusts";
            case 14 -> "/identity/sa-key-rotation";
            case 15 -> "/runtime/privileged-pod-escape";
            case 16 -> "/runtime/falco-privileged";
            case 17 -> "/runtime/lateral-admin-ports";
            case 18 -> "/runtime/osquery-persistence";
            case 19 -> "/runtime/edr-isolation";
            case 20 -> "/runtime/beaconing-alerts";
            case 21 -> "/appsec/public-secrets";
            case 22 -> "/appsec/dependency-confusion";
            case 23 -> "/appsec/unsigned-images";
            case 24 -> "/appsec/missing-sboms";
            case 25 -> "/appsec/reachable-kev-no-ticket";
            case 26 -> "/appsec/license-violations";
            case 27 -> "/appsec/iac-without-owner";
            case 28 -> "/appsec/public-sast";
            case 29 -> "/appsec/mobile-firmware";
            case 30 -> "/appsec/iast-without-campaign";
            case 31 -> "/program/sla-unassigned";
            case 32 -> "/program/stuck-campaigns";
            case 33 -> "/program/duplicate-clusters";
            case 34 -> "/program/accepted-review-due";
            case 35 -> "/program/compliance-unlinked";
            case 36 -> "/program/tenant-coverage";
            case 37 -> "/program/audit-anomalies";
            case 38 -> "/program/webhook-gaps";
            case 39 -> "/program/board-narratives";
            case 40 -> "/program/next-best-actions";
            default -> "/brief";
        };
    }
}
