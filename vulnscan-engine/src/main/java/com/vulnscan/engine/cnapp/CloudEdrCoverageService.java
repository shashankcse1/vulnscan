package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Falcon-style cue: public/internet-facing compute in inventory without a matching EDR agent.
 */
@Service
public class CloudEdrCoverageService {

    private final CloudAssetRepository assetRepository;
    private final EdrAgentRepository agentRepository;

    public CloudEdrCoverageService(CloudAssetRepository assetRepository, EdrAgentRepository agentRepository) {
        this.assetRepository = assetRepository;
        this.agentRepository = agentRepository;
    }

    public Map<String, Object> uncoveredPublicCompute(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 200));
        List<EdrAgentEntity> agents = agentRepository.findAll();
        Set<String> agentKeys = AgentHostMatcher.agentKeys(agents);

        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));

        List<Map<String, Object>> uncovered = new ArrayList<>();
        int publicCompute = 0;
        int coveredPublic = 0;
        for (CloudAssetEntity a : assets) {
            if (!a.isPublicExposure()) continue;
            if (!AgentHostMatcher.isCompute(a.getAssetType())) continue;
            publicCompute++;
            boolean covered = AgentHostMatcher.covered(a, agentKeys);
            if (covered) {
                coveredPublic++;
                continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("assetId", a.getId().toString());
            row.put("name", a.getName());
            row.put("type", a.getAssetType());
            row.put("provider", a.getProvider());
            row.put("externalId", a.getExternalId());
            row.put("accountId", a.getAccountId());
            row.put("public", true);
            row.put("agentCovered", false);
            List<String> owners = AttackPathRankerService.ownersFromTags(a.getTagsJson());
            row.put("owners", owners);
            row.put("assignee", owners.isEmpty() ? null : owners.get(0));
            uncovered.add(row);
            if (uncovered.size() >= cap) break;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publicCompute", publicCompute);
        out.put("coveredPublicCompute", coveredPublic);
        out.put("uncoveredPublicCompute", uncovered.size());
        out.put("uncovered", uncovered);
        out.put("agents", agents.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "public compute without matching EDR hostname/instance id");
        return out;
    }
}
