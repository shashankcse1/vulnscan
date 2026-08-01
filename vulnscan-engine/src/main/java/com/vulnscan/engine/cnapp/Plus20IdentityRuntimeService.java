package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrPolicyEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrPolicyRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/** Wave 26 Plus-20 — identity/runtime cues (6–10). */
@Service
public class Plus20IdentityRuntimeService {

    private final CloudAssetRepository assetRepository;
    private final EdrPolicyRepository policyRepository;
    private final EdrAgentRepository agentRepository;
    private final EdrSyncedAssetRepository syncedAssetRepository;

    public Plus20IdentityRuntimeService(CloudAssetRepository assetRepository,
                                        EdrPolicyRepository policyRepository,
                                        EdrAgentRepository agentRepository,
                                        EdrSyncedAssetRepository syncedAssetRepository) {
        this.assetRepository = assetRepository;
        this.policyRepository = policyRepository;
        this.agentRepository = agentRepository;
        this.syncedAssetRepository = syncedAssetRepository;
    }

    /** 6) Weak password / auth policy cues. */
    public Map<String, Object> weakPasswordPolicy(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "password", "policy", "directory", "entra", "okta", "cognito", "iam")) {
                continue;
            }
            if (!FortyPackSupport.metaHas(a, "minlength", "passwordpolicy", "complexity", "mfaoptional",
                    "allowweak", "expirepasswords\":false", "minimumpasswordlength")) continue;
            boolean weak = FortyPackSupport.metaHas(a, "minlength\":6", "minlength\":8", "expirepasswords\":false",
                    "requirenumbers\":false", "mfaoptional", "allowcommon");
            if (!weak && FortyPackSupport.metaHas(a, "passwordpolicy")) {
                weak = !FortyPackSupport.metaHas(a, "minlength\":14", "minlength\":12", "mfarequired");
            }
            if (!weak) continue;
            if (items.size() >= cap) break;
            items.add(TwentyPackSupport.row("HIGH", "directory/password policy weakness cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Password/auth policy weakness from identity inventory — not live IdP product");
    }

    /** 7) Over-permissioned Kubernetes service accounts. */
    public Map<String, Object> k8sSaWildcard(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "serviceaccount", "service-account", "sa", "rolebinding", "clusterrole")) {
                continue;
            }
            if (!FortyPackSupport.metaHas(a, "\"*\"", "verbs\":[\"*\"]", "resources\":[\"*\"]",
                    "cluster-admin", "wildcard", "escalate")) continue;
            if (items.size() >= cap) break;
            items.add(TwentyPackSupport.row("CRITICAL", "K8s SA/role with wildcard / cluster-admin cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "K8s RBAC wildcard / cluster-admin inventory cues — not live apiserver audit");
    }

    /** 8) Disabled EDR prevention policies. */
    public Map<String, Object> edrPolicyDisabled(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrPolicyEntity p : policyRepository.findAllByOrderByNameAsc()) {
            if (p.isEnabled()) continue;
            String type = p.getPolicyType() == null ? "" : p.getPolicyType().toLowerCase(Locale.ROOT);
            if (!(type.contains("prevention") || type.contains("response") || type.contains("device")
                    || type.isBlank())) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("policyId", p.getId().toString());
            row.put("name", p.getName());
            row.put("provider", p.getProvider());
            row.put("policyType", p.getPolicyType());
            row.put("assignedHosts", p.getAssignedHosts());
            row.put("severity", "HIGH");
            row.put("reason", "EDR prevention/response policy disabled");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Disabled EDR policies from sync — control-plane cue, not Falcon console");
    }

    /** 9) Enabled policies with zero assigned hosts. */
    public Map<String, Object> edrPolicyZeroHosts(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrPolicyEntity p : policyRepository.findAllByOrderByNameAsc()) {
            if (!p.isEnabled()) continue;
            if (p.getAssignedHosts() > 0) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("policyId", p.getId().toString());
            row.put("name", p.getName());
            row.put("provider", p.getProvider());
            row.put("policyType", p.getPolicyType());
            row.put("severity", "MEDIUM");
            row.put("reason", "enabled EDR policy with zero assigned hosts");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Enabled-but-unassigned EDR policies — coverage gap cue");
    }

    /** 10) osquery listening on risky ports. */
    public Map<String, Object> osqueryRiskyListeners(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("osquery")) {
            String blob = ((a.getName() == null ? "" : a.getName()) + " "
                    + (a.getMetadataJson() == null ? "" : a.getMetadataJson())).toLowerCase(Locale.ROOT);
            if (!(blob.contains(":22") || blob.contains(":3389") || blob.contains(":445")
                    || blob.contains(":2375") || blob.contains(":10250") || blob.contains("listen")
                    || blob.contains("0.0.0.0"))) continue;
            boolean risky = blob.contains(":22") || blob.contains(":3389") || blob.contains(":445")
                    || blob.contains(":2375") || blob.contains(":10250") || blob.contains("0.0.0.0");
            if (!risky) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", a.getName());
            row.put("externalId", a.getExternalId());
            row.put("status", a.getStatus());
            row.put("severity", "HIGH");
            row.put("reason", "osquery listening / risky port cue");
            items.add(row);
        }
        // Touch agents count for empty-state honesty
        if (items.isEmpty() && agentRepository.count() == 0) {
            // leave empty
        }
        return TwentyPackSupport.out(items, tenantId,
                "osquery ingest rows with listen/admin-port cues — runtime posture lite");
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }
}
