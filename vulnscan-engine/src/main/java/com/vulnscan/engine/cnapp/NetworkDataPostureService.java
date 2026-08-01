package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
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
 * Network + data posture pack: segmentation gaps, encryption, backup resilience,
 * data-exfiltration paths, recent internet exposure.
 */
@Service
public class NetworkDataPostureService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;

    public NetworkDataPostureService(CloudAssetRepository assetRepository,
                                     CloudAssetEdgeRepository edgeRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
    }

    /** 6) Network segmentation gaps — flat opens: edges / missing network controls. */
    public Map<String, Object> networkSegmentation(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<CloudAssetEntity> assets = assets(tenantId);
        Map<UUID, CloudAssetEntity> byId = index(assets);
        Set<UUID> ids = byId.keySet();
        int openEdges = 0;
        int peerEdges = 0;
        int anyAny = 0;
        List<Map<String, Object>> gaps = new ArrayList<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!ids.contains(e.getFromAssetId()) || !ids.contains(e.getToAssetId())) continue;
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (rel.startsWith("opens:")) {
                openEdges++;
                boolean wide = rel.contains("/0") || rel.contains("0.0.0.0") || rel.endsWith("/*")
                        || rel.contains("opens:tcp/-1") || rel.contains("opens:all");
                if (wide || rel.contains("/22") || rel.contains("/3389") || rel.contains("/445")) {
                    anyAny++;
                    if (gaps.size() < cap) {
                        CloudAssetEntity from = byId.get(e.getFromAssetId());
                        CloudAssetEntity to = byId.get(e.getToAssetId());
                        Map<String, Object> row = new LinkedHashMap<>();
                        row.put("from", name(from));
                        row.put("to", name(to));
                        row.put("relation", e.getRelation());
                        row.put("issue", wide ? "Overly broad open port / any-any" : "Admin port open");
                        row.put("severity", wide || (from != null && from.isPublicExposure()) ? "CRITICAL" : "HIGH");
                        gaps.add(row);
                    }
                }
            }
            if (rel.contains("peer") || rel.contains("tgw") || rel.contains("privatelink")) peerEdges++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("openEdges", openEdges);
        out.put("peerEdges", peerEdges);
        out.put("riskyOpens", anyAny);
        out.put("gaps", gaps);
        out.put("count", gaps.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Segmentation gaps from opens/peering graph edges");
        return out;
    }

    /** 7) Encryption posture — unencrypted data stores / volumes. */
    public Map<String, Object> encryptionPosture(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        int stores = 0;
        int unenc = 0;
        List<Map<String, Object>> rows = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!isDataOrVolume(a.getAssetType())) continue;
            stores++;
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
            boolean bad = meta.contains("\"encrypted\":false") || meta.contains("\"ssealgorithm\":\"none\"")
                    || meta.contains("\"encryption\":\"disabled\"") || meta.contains("\"enableencryption\":false")
                    || meta.contains("\"storageencrypted\":false");
            if (!bad) continue;
            unenc++;
            if (rows.size() >= cap) continue;
            Map<String, Object> row = assetRow(a);
            row.put("issue", "Encryption disabled / none");
            row.put("severity", a.isPublicExposure() ? "CRITICAL" : "HIGH");
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dataOrVolumeAssets", stores);
        out.put("unencrypted", unenc);
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Encryption posture from asset metadata heuristics");
        return out;
    }

    /** 8) Backup resilience — missing backup tags/config on critical stores. */
    public Map<String, Object> backupResilience(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        int criticalStores = 0;
        int missingBackup = 0;
        List<Map<String, Object>> rows = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!isDataOrVolume(a.getAssetType())) continue;
            if (a.getCriticality() < 3 && !a.isPublicExposure()) continue;
            criticalStores++;
            String blob = ((a.getTagsJson() == null ? "" : a.getTagsJson()) + " "
                    + (a.getMetadataJson() == null ? "" : a.getMetadataJson())).toLowerCase(Locale.ROOT);
            boolean hasBackup = blob.contains("backup") || blob.contains("snapshot")
                    || blob.contains("pitrm") || blob.contains("retention");
            if (hasBackup) continue;
            missingBackup++;
            if (rows.size() >= cap) continue;
            Map<String, Object> row = assetRow(a);
            row.put("issue", "No backup/snapshot/retention signal");
            row.put("severity", a.getCriticality() >= 4 ? "HIGH" : "MEDIUM");
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("criticalStores", criticalStores);
        out.put("missingBackup", missingBackup);
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Backup resilience heuristics on critical data/volume assets");
        return out;
    }

    /** 9) Data exfiltration paths — public root → sensitive data BFS. */
    public Map<String, Object> dataExfiltrationPaths(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<CloudAssetEntity> assets = assets(tenantId);
        Map<UUID, CloudAssetEntity> byId = index(assets);
        Set<UUID> ids = byId.keySet();
        Map<UUID, List<Edge>> adj = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!ids.contains(e.getFromAssetId()) || !ids.contains(e.getToAssetId())) continue;
            String rel = e.getRelation() == null ? "" : e.getRelation();
            String r = rel.toLowerCase(Locale.ROOT);
            if (!(r.startsWith("opens:") || r.contains("can-access") || r.contains("can-read")
                    || r.contains("assumes") || r.contains("contains-sensitive"))) continue;
            adj.computeIfAbsent(e.getFromAssetId(), k -> new ArrayList<>())
                    .add(new Edge(e.getToAssetId(), rel));
        }
        List<Map<String, Object>> paths = new ArrayList<>();
        for (CloudAssetEntity root : assets) {
            if (!root.isPublicExposure()) continue;
            Queue<State> q = new ArrayDeque<>();
            q.add(new State(root.getId(), List.of(name(root)), Set.of(root.getId())));
            while (!q.isEmpty() && paths.size() < cap) {
                State cur = q.poll();
                if (cur.hops.size() > 5) continue;
                CloudAssetEntity node = byId.get(cur.id);
                if (node != null && cur.hops.size() > 1 && isSensitive(node)) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("from", name(root));
                    row.put("to", name(node));
                    row.put("path", cur.hops);
                    row.put("hops", cur.hops.size() - 1);
                    row.put("severity", "CRITICAL");
                    row.put("riskScore", Math.min(100, 60 + cur.hops.size() * 8));
                    paths.add(row);
                    continue;
                }
                for (Edge edge : adj.getOrDefault(cur.id, List.of())) {
                    if (cur.seen.contains(edge.to)) continue;
                    List<String> next = new ArrayList<>(cur.hops);
                    next.add(name(byId.get(edge.to)));
                    Set<UUID> seen = new LinkedHashSet<>(cur.seen);
                    seen.add(edge.to);
                    q.add(new State(edge.to, next, seen));
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("paths", paths);
        out.put("count", paths.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Public→sensitive data exfiltration path BFS");
        return out;
    }

    /** 10) Recently exposed internet-facing assets (last N days first-seen proxy via lastSeen). */
    public Map<String, Object> internetExposureRecent(int days, int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        int window = Math.max(1, Math.min(days, 90));
        Instant since = Instant.now().minus(Duration.ofDays(window));
        List<Map<String, Object>> rows = new ArrayList<>();
        int recentPublic = 0;
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!a.isPublicExposure()) continue;
            Instant seen = a.getLastSeenAt() == null ? Instant.EPOCH : a.getLastSeenAt();
            // treat recently-seen public assets as "active exposure surface"
            if (seen.isBefore(since)) continue;
            recentPublic++;
            if (rows.size() >= cap) continue;
            Map<String, Object> row = assetRow(a);
            row.put("lastSeenAt", seen.toString());
            row.put("severity", a.getCriticality() >= 4 ? "CRITICAL" : "HIGH");
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("windowDays", window);
        out.put("recentPublic", recentPublic);
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Active internet-facing assets seen within window");
        return out;
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private static Map<UUID, CloudAssetEntity> index(List<CloudAssetEntity> assets) {
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets) byId.put(a.getId(), a);
        return byId;
    }

    private static Map<String, Object> assetRow(CloudAssetEntity a) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("assetId", a.getId().toString());
        row.put("name", a.getName());
        row.put("type", a.getAssetType());
        row.put("provider", a.getProvider());
        row.put("public", a.isPublicExposure());
        row.put("criticality", a.getCriticality());
        return row;
    }

    private static boolean isDataOrVolume(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.contains("s3") || t.contains("storage") || t.contains("gcs") || t.contains("rds")
                || t.contains("sql") || t.contains("disk") || t.contains("ebs") || t.contains("volume")
                || t.contains("snapshot") || t.contains("bucket") || t.contains("dynamodb")
                || t.contains("bigquery");
    }

    private static boolean isSensitive(CloudAssetEntity a) {
        String t = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
        String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
        return t.contains("s3") || t.contains("rds") || t.contains("secret") || t.contains("sql")
                || tags.contains("classification") || tags.contains("\"pii\"") || tags.contains("\"pci\"");
    }

    private static String name(CloudAssetEntity a) {
        if (a == null) return "?";
        return a.getName() == null ? a.getId().toString() : a.getName();
    }

    private static String tid(UUID tenantId) {
        return tenantId == null ? null : tenantId.toString();
    }

    private record Edge(UUID to, String rel) {}
    private record State(UUID id, List<String> hops, Set<UUID> seen) {}
}
