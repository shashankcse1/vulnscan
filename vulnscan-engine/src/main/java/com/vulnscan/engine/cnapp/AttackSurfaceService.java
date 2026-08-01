package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Attack Surface Management (ASM) lite — internet-facing assets + open-port edges.
 * Wiz/Falcon Exposure Management style cue over inventory graph, not a commercial ASM crawler.
 */
@Service
public class AttackSurfaceService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;

    public AttackSurfaceService(CloudAssetRepository assetRepository,
                                CloudAssetEdgeRepository edgeRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
    }

    public Map<String, Object> exposure(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        Set<UUID> ids = new LinkedHashSet<>();
        for (CloudAssetEntity a : assets) {
            byId.put(a.getId(), a);
            ids.add(a.getId());
        }

        Map<UUID, List<String>> openPorts = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!ids.contains(e.getFromAssetId()) && !ids.contains(e.getToAssetId())) continue;
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!rel.startsWith("opens:")) continue;
            openPorts.computeIfAbsent(e.getToAssetId(), k -> new ArrayList<>()).add(rel);
            openPorts.computeIfAbsent(e.getFromAssetId(), k -> new ArrayList<>()).add(rel);
        }

        int internetFacing = 0;
        int withOpenPorts = 0;
        int highRisk = 0;
        List<Map<String, Object>> surfaces = new ArrayList<>();
        Map<String, Integer> byType = new LinkedHashMap<>();
        Map<String, Integer> byProvider = new LinkedHashMap<>();

        for (CloudAssetEntity a : assets) {
            boolean pub = a.isPublicExposure();
            List<String> ports = openPorts.getOrDefault(a.getId(), List.of());
            if (!pub && ports.isEmpty()) continue;
            internetFacing++;
            if (!ports.isEmpty()) withOpenPorts++;
            String type = a.getAssetType() == null ? "unknown" : a.getAssetType();
            byType.merge(type, 1, Integer::sum);
            byProvider.merge(a.getProvider() == null ? "unknown" : a.getProvider(), 1, Integer::sum);

            boolean riskyPort = ports.stream().anyMatch(p ->
                    p.contains("/22") || p.contains("/3389") || p.contains("/445")
                            || p.contains("/3306") || p.contains("/5432") || p.contains("/27017"));
            int risk = (pub ? 40 : 10) + Math.min(30, ports.size() * 5) + (riskyPort ? 25 : 0)
                    + Math.min(20, a.getCriticality() * 4);
            if (risk >= 70) highRisk++;

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("assetId", a.getId().toString());
            row.put("name", a.getName());
            row.put("type", type);
            row.put("provider", a.getProvider());
            row.put("region", a.getRegion());
            row.put("public", pub);
            row.put("openPorts", ports.stream().distinct().limit(12).toList());
            row.put("riskyAdminPort", riskyPort);
            row.put("criticality", a.getCriticality());
            row.put("riskScore", Math.min(100, risk));
            row.put("severity", risk >= 70 ? "CRITICAL" : risk >= 50 ? "HIGH" : "MEDIUM");
            row.put("owners", AttackPathRankerService.ownersFromTags(a.getTagsJson()));
            surfaces.add(row);
        }
        surfaces.sort((x, y) -> Integer.compare(
                ((Number) y.get("riskScore")).intValue(),
                ((Number) x.get("riskScore")).intValue()));
        if (surfaces.size() > cap) surfaces = new ArrayList<>(surfaces.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("internetFacing", internetFacing);
        out.put("withOpenPorts", withOpenPorts);
        out.put("highRisk", highRisk);
        out.put("byType", byType);
        out.put("byProvider", byProvider);
        out.put("surfaces", surfaces);
        out.put("count", surfaces.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "ASM lite from publicExposure + opens:proto/port graph edges");
        return out;
    }
}
