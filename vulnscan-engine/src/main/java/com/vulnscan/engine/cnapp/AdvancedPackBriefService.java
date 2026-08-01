package com.vulnscan.engine.cnapp;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Rollup of the 20+ advanced Wiz/Falcon control-plane capabilities for the Advanced UI.
 */
@Service
public class AdvancedPackBriefService {

    private final HygienePostureService hygiene;
    private final NetworkDataPostureService networkData;
    private final IdentityWorkloadService identityWorkload;
    private final ProgramIntelligenceService program;

    public AdvancedPackBriefService(HygienePostureService hygiene,
                                    NetworkDataPostureService networkData,
                                    IdentityWorkloadService identityWorkload,
                                    ProgramIntelligenceService program) {
        this.hygiene = hygiene;
        this.networkData = networkData;
        this.identityWorkload = identityWorkload;
        this.program = program;
    }

    public Map<String, Object> brief(UUID tenantId) {
        Map<String, Object> stale = hygiene.staleAssets(30, 5, tenantId);
        Map<String, Object> shadow = hygiene.shadowIt(5, tenantId);
        Map<String, Object> sensors = hygiene.sensorHealth(5, tenantId);
        Map<String, Object> policies = hygiene.policyCoverage(5, tenantId);
        Map<String, Object> clouds = hygiene.multiCloudComparison(tenantId);
        Map<String, Object> seg = networkData.networkSegmentation(5, tenantId);
        Map<String, Object> enc = networkData.encryptionPosture(5, tenantId);
        Map<String, Object> backup = networkData.backupResilience(5, tenantId);
        Map<String, Object> exfil = networkData.dataExfiltrationPaths(5, tenantId);
        Map<String, Object> recent = networkData.internetExposureRecent(14, 5, tenantId);
        Map<String, Object> privesc = identityWorkload.privilegeEscalation(5, tenantId);
        Map<String, Object> trusts = identityWorkload.crossAccountTrusts(5, tenantId);
        Map<String, Object> orphans = identityWorkload.orphanedIdentities(5, tenantId);
        Map<String, Object> escape = identityWorkload.containerEscapeRisk(5, tenantId);
        Map<String, Object> k8s = identityWorkload.k8sAdmissionGaps(5, tenantId);
        Map<String, Object> campaigns = program.remediationCampaigns(5, tenantId);
        Map<String, Object> mttr = program.mttrTrend(tenantId);
        Map<String, Object> clusters = program.findingClusters(5, tenantId);
        Map<String, Object> triage = program.autoTriage(5, tenantId);
        Map<String, Object> heat = program.criticalityHeatmap(tenantId);
        Map<String, Object> toxic = program.toxicComboFeed(5, tenantId);
        Map<String, Object> supply = program.supplyChainRisk(5, tenantId);
        Map<String, Object> compliance = program.complianceDrift(tenantId);
        Map<String, Object> webhooks = program.webhookAlertPreview(5, tenantId);

        List<Map<String, Object>> capabilities = new ArrayList<>();
        capabilities.add(cap(1, "STALE_ASSETS", stale.get("staleAssets")));
        capabilities.add(cap(2, "SHADOW_IT", shadow.get("noOwner")));
        capabilities.add(cap(3, "SENSOR_HEALTH", sensors.get("offline")));
        capabilities.add(cap(4, "POLICY_COVERAGE", policies.get("disabledPolicies")));
        capabilities.add(cap(5, "MULTI_CLOUD", clouds.get("count")));
        capabilities.add(cap(6, "SEGMENTATION", seg.get("riskyOpens")));
        capabilities.add(cap(7, "ENCRYPTION", enc.get("unencrypted")));
        capabilities.add(cap(8, "BACKUP", backup.get("missingBackup")));
        capabilities.add(cap(9, "DATA_EXFIL", exfil.get("count")));
        capabilities.add(cap(10, "RECENT_EXPOSURE", recent.get("recentPublic")));
        capabilities.add(cap(11, "PRIV_ESC", privesc.get("count")));
        capabilities.add(cap(12, "CROSS_ACCOUNT", trusts.get("trustSignals")));
        capabilities.add(cap(13, "ORPHANED_NHI", orphans.get("orphaned")));
        capabilities.add(cap(14, "CONTAINER_ESCAPE", escape.get("riskyWorkloads")));
        capabilities.add(cap(15, "K8S_ADMISSION", k8s.get("missingAdmission")));
        capabilities.add(cap(16, "REMEDIATION", campaigns.get("count")));
        capabilities.add(cap(17, "MTTR", mttr.get("mttrDays")));
        capabilities.add(cap(18, "CLUSTERS", clusters.get("count")));
        capabilities.add(cap(19, "AUTO_TRIAGE", triage.get("count")));
        capabilities.add(cap(20, "HEATMAP_HOT", heat.get("hotCells")));
        capabilities.add(cap(21, "TOXIC_FEED", toxic.get("toxicPathCount")));
        capabilities.add(cap(22, "SUPPLY_CHAIN", supply.get("maliciousFindings")));
        capabilities.add(cap(23, "COMPLIANCE", 1));
        capabilities.add(cap(24, "WEBHOOK_PREVIEW", webhooks.get("wouldFire")));

        List<String> recommendations = new ArrayList<>();
        if (num(escape.get("riskyWorkloads")) > 0) {
            recommendations.add("Remove privileged/hostPath workloads (container escape risk).");
        }
        if (num(enc.get("unencrypted")) > 0) {
            recommendations.add("Enable encryption at rest on unencrypted data stores/volumes.");
        }
        if (num(orphans.get("orphaned")) > 0) {
            recommendations.add("Disable unused/orphaned non-human identities.");
        }
        if (num(seg.get("riskyOpens")) > 0) {
            recommendations.add("Tighten overly broad security-group / firewall opens.");
        }
        if (num(sensors.get("offline")) > 0 || num(sensors.get("reducedFunctionality")) > 0) {
            recommendations.add("Restore offline / RFM EDR sensors.");
        }
        if (recommendations.isEmpty()) {
            recommendations.add("Keep inventory enrich + EDR sync continuous; re-check Advanced weekly.");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("generatedAt", Instant.now().toString());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("capabilityCount", capabilities.size());
        out.put("capabilities", capabilities);
        out.put("recommendations", recommendations);
        out.put("hygiene", Map.of(
                "stale", stale.get("staleAssets"),
                "shadowNoOwner", shadow.get("noOwner"),
                "sensorOffline", sensors.get("offline"),
                "policyDisabled", policies.get("disabledPolicies")));
        out.put("networkData", Map.of(
                "riskyOpens", seg.get("riskyOpens"),
                "unencrypted", enc.get("unencrypted"),
                "missingBackup", backup.get("missingBackup"),
                "exfilPaths", exfil.get("count")));
        out.put("identityWorkload", Map.of(
                "privEsc", privesc.get("count"),
                "orphanedNhi", orphans.get("orphaned"),
                "containerEscape", escape.get("riskyWorkloads"),
                "k8sGaps", k8s.get("count")));
        out.put("program", Map.of(
                "campaigns", campaigns.get("count"),
                "mttrDays", mttr.get("mttrDays"),
                "webhookWouldFire", webhooks.get("wouldFire"),
                "supplyMalicious", supply.get("maliciousFindings")));
        out.put("compliance", compliance.get("summary"));
        out.put("cue", "Advanced pack brief — 24 Wiz/Falcon-inspired control-plane capabilities");
        return out;
    }

    private static Map<String, Object> cap(int id, String code, Object metric) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("code", code);
        m.put("metric", metric == null ? 0 : metric);
        return m;
    }

    private static int num(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
