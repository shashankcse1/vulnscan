package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrIncidentEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.HostVulnEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrIncidentRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 24 Twenty Pack — identity/runtime cues (6–10).
 */
@Service
public class TwentyIdentityRuntimeService {

    private final CloudAssetRepository assetRepository;
    private final EdrAgentRepository agentRepository;
    private final EdrIncidentRepository incidentRepository;
    private final HostVulnRepository hostVulnRepository;
    private final FindingRepository findingRepository;
    private final RemediationCampaignRepository campaignRepository;

    public TwentyIdentityRuntimeService(CloudAssetRepository assetRepository,
                                        EdrAgentRepository agentRepository,
                                        EdrIncidentRepository incidentRepository,
                                        HostVulnRepository hostVulnRepository,
                                        FindingRepository findingRepository,
                                        RemediationCampaignRepository campaignRepository) {
        this.assetRepository = assetRepository;
        this.agentRepository = agentRepository;
        this.incidentRepository = incidentRepository;
        this.hostVulnRepository = hostVulnRepository;
        this.findingRepository = findingRepository;
        this.campaignRepository = campaignRepository;
    }

    /** 6) IMDSv1 / optional tokens. */
    public Map<String, Object> imdsv1Enabled(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "ec2", "instance", "vm", "compute", "gce")) continue;
            if (!FortyPackSupport.metaHas(a, "imdsv1", "httptokens\": \"optional", "httptokens\":\"optional",
                    "metadataoptions", "metadatav1", "http_tokens=optional")) {
                continue;
            }
            if (FortyPackSupport.metaHas(a, "httptokens\":\"required", "imdsv2-only", "required")) continue;
            if (items.size() >= cap) continue;
            items.add(TwentyPackSupport.row("HIGH", "IMDSv1 / optional metadata tokens cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Compute assets with IMDSv1/optional token cues — inventory metadata, not live IMDS probe");
    }

    /** 7) Pods/workloads missing workload identity. */
    public Map<String, Object> podsMissingWorkloadIdentity(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "pod", "deployment", "workload", "statefulset", "daemonset", "job")) {
                continue;
            }
            boolean cloudSdk = FortyPackSupport.metaHas(a, "aws.", "azure.", "gcp.", "cloud.aws", "gcloud", "sdk");
            boolean identity = FortyPackSupport.metaHas(a, "irsa", "workload-identity", "workloadidentity",
                    "managed-identity", "managedidentity", "serviceaccountannotation", "iam.amazonaws.com/role");
            if (!cloudSdk && !FortyPackSupport.metaHas(a, "env:", "secret", "credential")) continue;
            if (identity) continue;
            if (items.size() >= cap) continue;
            items.add(TwentyPackSupport.row("HIGH", "workload without IRSA/workload-identity cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "K8s workloads lacking workload-identity metadata — not live kube API RBAC product");
    }

    /** 8) Offline EDR agents on critical/public compute. */
    public Map<String, Object> edrAgentsOfflineCritical(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Instant stale = Instant.now().minus(Duration.ofDays(7));
        Map<String, CloudAssetEntity> byHost = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (a.getName() != null) byHost.put(a.getName().toLowerCase(Locale.ROOT), a);
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrAgentEntity ag : agentRepository.findAll()) {
            String st = ag.getStatus() == null ? "" : ag.getStatus().toLowerCase(Locale.ROOT);
            boolean offline = st.contains("offline") || st.contains("inactive") || st.contains("disconnect")
                    || (ag.getLastSeenAt() != null && ag.getLastSeenAt().isBefore(stale));
            if (!offline) continue;
            CloudAssetEntity a = byHost.get(ag.getHostname() == null ? "" : ag.getHostname().toLowerCase(Locale.ROOT));
            boolean critical = a != null && (a.isPublicExposure() || a.getCriticality() >= 3
                    || FortyPackSupport.metaHas(a, "critical", "tier:1", "prod"));
            if (a != null && !critical) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("hostname", ag.getHostname());
            row.put("provider", ag.getProvider());
            row.put("status", ag.getStatus());
            row.put("lastSeenAt", ag.getLastSeenAt() == null ? null : ag.getLastSeenAt().toString());
            if (a != null) row.putAll(FortyPackSupport.baseAsset(a));
            row.put("severity", "CRITICAL");
            row.put("reason", "EDR agent offline/stale on critical or public host");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Offline/stale EDR agents joined to inventory criticality — not Falcon SaaS isolation product");
    }

    /** 9) Open EDR incidents without remediation campaign. */
    public Map<String, Object> openIncidentsNoCampaign(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<RemediationCampaignEntity> camps = campaignRepository.findAll();
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrIncidentEntity inc : incidentRepository.findAll()) {
            String st = inc.getStatus() == null ? "open" : inc.getStatus().toLowerCase(Locale.ROOT);
            if (st.contains("closed") || st.contains("resolved") || st.contains("done")) continue;
            String title = inc.getTitle() == null ? "" : inc.getTitle().toLowerCase(Locale.ROOT);
            String host = inc.getHostname() == null ? "" : inc.getHostname().toLowerCase(Locale.ROOT);
            boolean linked = false;
            for (RemediationCampaignEntity c : camps) {
                String ct = (c.getTitle() == null ? "" : c.getTitle()) + " " + (c.getCampaignKey() == null ? "" : c.getCampaignKey());
                ct = ct.toLowerCase(Locale.ROOT);
                if ((!title.isBlank() && ct.contains(title.substring(0, Math.min(12, title.length()))))
                        || (!host.isBlank() && ct.contains(host))) {
                    linked = true;
                    break;
                }
            }
            if (linked) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("incidentId", inc.getId().toString());
            row.put("title", inc.getTitle());
            row.put("severity", inc.getSeverity() == null ? "HIGH" : inc.getSeverity().toUpperCase(Locale.ROOT));
            row.put("status", inc.getStatus());
            row.put("hostname", inc.getHostname());
            row.put("provider", inc.getProvider());
            row.put("reason", "open EDR incident without matching remediation campaign");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Open EDR incidents without Detect campaign linkage — control-plane cue");
    }

    /** 10) Critical host vulns without ticket on findings. */
    public Map<String, Object> hostVulnCriticalUnticketed(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<FindingEntity> findings = findingRepository.findTop200ByOrderByRiskScoreDesc();
        List<Map<String, Object>> items = new ArrayList<>();
        for (HostVulnEntity hv : hostVulnRepository.findAll()) {
            String sev = hv.getSeverity() == null ? "" : hv.getSeverity().toUpperCase(Locale.ROOT);
            if (!sev.contains("CRITICAL") && !sev.equals("HIGH")) continue;
            boolean ticketed = false;
            String cve = hv.getCveId() == null ? "" : hv.getCveId();
            for (FindingEntity f : findings) {
                if (tenantId != null && f.getTenantId() != null
                        && !TenantScope.normalize(tenantId).equals(f.getTenantId())) continue;
                String rem = f.getRemediation() == null ? "" : f.getRemediation();
                boolean cveMatch = cve.equalsIgnoreCase(f.getCveId() == null ? "" : f.getCveId())
                        || FortyPackSupport.fblob(f).contains(cve.toLowerCase(Locale.ROOT));
                if (cveMatch && rem.toLowerCase(Locale.ROOT).contains("ticket")) {
                    ticketed = true;
                    break;
                }
            }
            if (ticketed) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("hostname", hv.getHostname());
            row.put("cveId", hv.getCveId());
            row.put("severity", sev);
            row.put("provider", hv.getProvider());
            row.put("exploited", hv.isExploited());
            row.put("reason", "critical/high host CVE without ticketed finding");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Host vuln index CRITICAL/HIGH without Ticket … on findings — Spotlight/EDR cue");
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }
}
