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
 * Cypher-lite graph query over inventory edges (Wiz Security Graph operator surface).
 */
@Service
public class GraphQueryService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;

    public GraphQueryService(CloudAssetRepository assetRepository, CloudAssetEdgeRepository edgeRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
    }

    /**
     * Filters: provider, type, publicOnly, relation, fromType, toType, nameContains; pathFrom + depth.
     */
    public Map<String, Object> query(Map<String, String> filters) {
        return query(filters, null);
    }

    public Map<String, Object> query(Map<String, String> filters, UUID tenantId) {
        Map<String, String> f = filters == null ? Map.of() : filters;
        String provider = f.get("provider");
        String type = f.get("type");
        boolean publicOnly = "true".equalsIgnoreCase(f.getOrDefault("publicOnly", "false"));
        String relation = f.get("relation");
        String nameContains = f.get("nameContains");
        String pathFrom = f.get("pathFrom");
        int depth = 2;
        try {
            depth = Integer.parseInt(f.getOrDefault("depth", "2"));
        } catch (Exception ignored) {
        }
        depth = Math.max(1, Math.min(depth, 5));

        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        Set<UUID> assetIds = new LinkedHashSet<>();
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets) {
            byId.put(a.getId(), a);
            assetIds.add(a.getId());
        }
        List<CloudAssetEdgeEntity> edges = edgeRepository.findAll().stream()
                .filter(e -> assetIds.contains(e.getFromAssetId()) && assetIds.contains(e.getToAssetId()))
                .toList();

        List<Map<String, Object>> matchedNodes = new ArrayList<>();
        for (CloudAssetEntity a : assets) {
            if (provider != null && !provider.isBlank() && !provider.equalsIgnoreCase(a.getProvider())) continue;
            if (type != null && !type.isBlank()
                    && (a.getAssetType() == null || !a.getAssetType().toLowerCase(Locale.ROOT).contains(type.toLowerCase(Locale.ROOT)))) {
                continue;
            }
            if (publicOnly && !a.isPublicExposure()) continue;
            if (nameContains != null && !nameContains.isBlank()) {
                String blob = ((a.getName() == null ? "" : a.getName()) + " "
                        + (a.getExternalId() == null ? "" : a.getExternalId())).toLowerCase(Locale.ROOT);
                if (!blob.contains(nameContains.toLowerCase(Locale.ROOT))) continue;
            }
            matchedNodes.add(nodeView(a));
            if (matchedNodes.size() >= 200) break;
        }

        List<Map<String, Object>> matchedEdges = new ArrayList<>();
        for (CloudAssetEdgeEntity e : edges) {
            if (relation != null && !relation.isBlank() && !relation.equalsIgnoreCase(e.getRelation())) continue;
            CloudAssetEntity from = byId.get(e.getFromAssetId());
            CloudAssetEntity to = byId.get(e.getToAssetId());
            if (from == null || to == null) continue;
            String fromType = f.get("fromType");
            String toType = f.get("toType");
            if (fromType != null && !fromType.isBlank()
                    && (from.getAssetType() == null || !from.getAssetType().toLowerCase(Locale.ROOT).contains(fromType.toLowerCase(Locale.ROOT)))) {
                continue;
            }
            if (toType != null && !toType.isBlank()
                    && (to.getAssetType() == null || !to.getAssetType().toLowerCase(Locale.ROOT).contains(toType.toLowerCase(Locale.ROOT)))) {
                continue;
            }
            matchedEdges.add(Map.of(
                    "from", e.getFromAssetId().toString(),
                    "to", e.getToAssetId().toString(),
                    "relation", e.getRelation(),
                    "fromName", from.getName() == null ? "" : from.getName(),
                    "toName", to.getName() == null ? "" : to.getName()
            ));
            if (matchedEdges.size() >= 400) break;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nodes", matchedNodes);
        out.put("edges", matchedEdges);
        out.put("nodeCount", matchedNodes.size());
        out.put("edgeCount", matchedEdges.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());

        if (pathFrom != null && !pathFrom.isBlank()) {
            try {
                UUID start = UUID.fromString(pathFrom);
                out.put("paths", pathsFrom(start, depth, byId, edges));
            } catch (IllegalArgumentException e) {
                // also allow match by external id / name
                UUID start = null;
                for (CloudAssetEntity a : assets) {
                    if (pathFrom.equals(a.getExternalId()) || pathFrom.equalsIgnoreCase(a.getName())) {
                        start = a.getId();
                        break;
                    }
                }
                if (start != null) out.put("paths", pathsFrom(start, depth, byId, edges));
                else out.put("paths", List.of());
            }
        }
        return out;
    }

    private List<Map<String, Object>> pathsFrom(UUID start, int depth,
                                                Map<UUID, CloudAssetEntity> byId,
                                                List<CloudAssetEdgeEntity> edges) {
        List<Map<String, Object>> paths = new ArrayList<>();
        dfs(start, depth, new ArrayList<>(), new LinkedHashSet<>(), byId, edges, paths);
        return paths;
    }

    private void dfs(UUID current, int remaining, List<String> path, Set<UUID> seen,
                     Map<UUID, CloudAssetEntity> byId, List<CloudAssetEdgeEntity> edges,
                     List<Map<String, Object>> out) {
        CloudAssetEntity a = byId.get(current);
        if (a == null || !seen.add(current)) return;
        path.add((a.getAssetType() == null ? "?" : a.getAssetType()) + ":" + a.getName());
        if (path.size() > 1) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("hops", path.size() - 1);
            row.put("path", List.copyOf(path));
            row.put("endPublic", a.isPublicExposure());
            out.add(row);
            if (out.size() >= 40) return;
        }
        if (remaining <= 0) {
            path.remove(path.size() - 1);
            seen.remove(current);
            return;
        }
        for (CloudAssetEdgeEntity e : edges) {
            UUID next = null;
            if (e.getFromAssetId().equals(current)) next = e.getToAssetId();
            else if (e.getToAssetId().equals(current)) next = e.getFromAssetId();
            if (next != null && !seen.contains(next)) {
                dfs(next, remaining - 1, path, seen, byId, edges, out);
                if (out.size() >= 40) break;
            }
        }
        path.remove(path.size() - 1);
        seen.remove(current);
    }

    private static Map<String, Object> nodeView(CloudAssetEntity a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.getId().toString());
        m.put("name", a.getName());
        m.put("type", a.getAssetType());
        m.put("provider", a.getProvider());
        m.put("public", a.isPublicExposure());
        m.put("region", a.getRegion());
        m.put("accountId", a.getAccountId());
        m.put("externalId", a.getExternalId());
        return m;
    }
}
