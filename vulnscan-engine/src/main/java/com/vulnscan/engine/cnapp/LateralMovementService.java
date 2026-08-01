package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.UUID;

/**
 * Lateral-movement path finder (Falcon/Wiz-inspired): BFS over peering / opens / assumes /
 * can-access edges from public or high-privilege roots. Graph walk only — not eBPF telemetry.
 */
@Service
public class LateralMovementService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;

    public LateralMovementService(CloudAssetRepository assetRepository,
                                  CloudAssetEdgeRepository edgeRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
    }

    public Map<String, Object> paths(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        Set<UUID> ids = new LinkedHashSet<>();
        for (CloudAssetEntity a : assets) {
            byId.put(a.getId(), a);
            ids.add(a.getId());
        }

        Map<UUID, List<Hop>> adj = new LinkedHashMap<>();
        int lateralEdges = 0;
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!ids.contains(e.getFromAssetId()) || !ids.contains(e.getToAssetId())) continue;
            String rel = e.getRelation() == null ? "" : e.getRelation();
            if (!isLateral(rel)) continue;
            lateralEdges++;
            adj.computeIfAbsent(e.getFromAssetId(), k -> new ArrayList<>())
                    .add(new Hop(e.getToAssetId(), rel));
            // undirected for peering/opens style movement
            if (rel.toLowerCase(Locale.ROOT).startsWith("opens:")
                    || rel.toLowerCase(Locale.ROOT).contains("peer")
                    || rel.toLowerCase(Locale.ROOT).contains("tgw")) {
                adj.computeIfAbsent(e.getToAssetId(), k -> new ArrayList<>())
                        .add(new Hop(e.getFromAssetId(), rel));
            }
        }

        List<CloudAssetEntity> roots = assets.stream()
                .filter(a -> a.isPublicExposure() || isIdentity(a.getAssetType()))
                .limit(40)
                .toList();

        List<Map<String, Object>> paths = new ArrayList<>();
        int reachableSensitive = 0;
        for (CloudAssetEntity root : roots) {
            List<List<Hop>> found = bfs(root.getId(), adj, 4, 8);
            for (List<Hop> chain : found) {
                if (chain.isEmpty()) continue;
                UUID last = chain.get(chain.size() - 1).to;
                CloudAssetEntity dest = byId.get(last);
                if (dest == null) continue;
                boolean sensitive = isSensitive(dest);
                if (sensitive) reachableSensitive++;
                int risk = (root.isPublicExposure() ? 35 : 15) + chain.size() * 10
                        + (sensitive ? 30 : 0) + (hasAdminHop(chain) ? 20 : 0);
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("from", root.getName());
                row.put("fromId", root.getId().toString());
                row.put("to", dest.getName());
                row.put("toId", dest.getId().toString());
                row.put("hops", chain.size());
                row.put("path", formatPath(root, chain, byId));
                row.put("relations", chain.stream().map(h -> h.rel).toList());
                row.put("reachesSensitive", sensitive);
                row.put("riskScore", Math.min(100, risk));
                row.put("severity", risk >= 70 ? "CRITICAL" : risk >= 45 ? "HIGH" : "MEDIUM");
                paths.add(row);
            }
        }
        paths.sort((a, b) -> Integer.compare(
                ((Number) b.get("riskScore")).intValue(),
                ((Number) a.get("riskScore")).intValue()));
        if (paths.size() > cap) paths = new ArrayList<>(paths.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("lateralEdges", lateralEdges);
        out.put("rootsEvaluated", roots.size());
        out.put("reachableSensitive", reachableSensitive);
        out.put("paths", paths);
        out.put("count", paths.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Lateral movement BFS over opens/assumes/can-access/peering edges");
        return out;
    }

    private static List<List<Hop>> bfs(UUID start, Map<UUID, List<Hop>> adj, int maxDepth, int maxPaths) {
        List<List<Hop>> out = new ArrayList<>();
        Queue<PathState> q = new ArrayDeque<>();
        q.add(new PathState(start, List.of(), Set.of(start)));
        while (!q.isEmpty() && out.size() < maxPaths) {
            PathState cur = q.poll();
            if (cur.chain.size() >= maxDepth) continue;
            for (Hop h : adj.getOrDefault(cur.node, List.of())) {
                if (cur.seen.contains(h.to)) continue;
                List<Hop> next = new ArrayList<>(cur.chain);
                next.add(h);
                Set<UUID> seen = new LinkedHashSet<>(cur.seen);
                seen.add(h.to);
                if (next.size() >= 2) out.add(next);
                q.add(new PathState(h.to, next, seen));
                if (out.size() >= maxPaths) break;
            }
        }
        return out;
    }

    private static boolean isLateral(String rel) {
        String r = rel.toLowerCase(Locale.ROOT);
        return r.startsWith("opens:") || r.contains("assumes") || r.contains("can-access")
                || r.contains("peer") || r.contains("tgw") || r.contains("privatelink")
                || r.contains("admin-of") || r.contains("runs-on");
    }

    private static boolean isIdentity(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.contains("iam") || t.contains("role") || t.contains("identity")
                || t.contains("service-account") || t.contains("principal");
    }

    private static boolean isSensitive(CloudAssetEntity a) {
        String t = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
        String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
        return t.contains("s3") || t.contains("rds") || t.contains("secret") || t.contains("kms")
                || t.contains("sql") || t.contains("bucket") || tags.contains("classification")
                || tags.contains("\"pii\"") || tags.contains("contains-sensitive");
    }

    private static boolean hasAdminHop(List<Hop> chain) {
        return chain.stream().anyMatch(h -> {
            String r = h.rel.toLowerCase(Locale.ROOT);
            return r.contains("admin") || r.contains("assumes");
        });
    }

    private static List<String> formatPath(CloudAssetEntity root, List<Hop> chain,
                                           Map<UUID, CloudAssetEntity> byId) {
        List<String> labels = new ArrayList<>();
        labels.add(root.getName() == null ? root.getId().toString() : root.getName());
        for (Hop h : chain) {
            CloudAssetEntity n = byId.get(h.to);
            labels.add((n == null || n.getName() == null) ? h.to.toString() : n.getName());
        }
        return labels;
    }

    private record Hop(UUID to, String rel) {}
    private record PathState(UUID node, List<Hop> chain, Set<UUID> seen) {}
}
