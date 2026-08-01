package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Best-practice K8s → cloud join: map cluster findings to EKS/AKS/GKE inventory assets.
 */
@Service
public class K8sCloudLinker {

    private final FindingRepository findingRepository;
    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;

    public K8sCloudLinker(FindingRepository findingRepository,
                          CloudAssetRepository assetRepository,
                          CloudAssetEdgeRepository edgeRepository) {
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
    }

    public Map<String, Object> link() {
        List<CloudAssetEntity> clusters = assetRepository.findAll().stream()
                .filter(a -> isCluster(a.getAssetType()))
                .toList();
        List<CloudAssetEntity> k8sNodes = assetRepository.findAll().stream()
                .filter(a -> "k8s".equalsIgnoreCase(a.getProvider()))
                .toList();
        List<FindingEntity> findings = findingRepository.findTop200ByOrderByRiskScoreDesc();
        List<Map<String, Object>> links = new ArrayList<>();
        int matched = 0;
        int edges = 0;
        for (FindingEntity f : findings) {
            if (!looksK8s(f)) continue;
            CloudAssetEntity hit = matchCluster(f, clusters);
            if (hit == null) continue;
            matched++;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingTitle", f.getTitle());
            row.put("severity", f.getSeverity() == null ? "" : f.getSeverity().name());
            row.put("location", f.getLocation());
            row.put("clusterAssetId", hit.getId().toString());
            row.put("clusterName", hit.getName());
            row.put("provider", hit.getProvider());
            row.put("assetType", hit.getAssetType());
            row.put("public", hit.isPublicExposure());
            row.put("lineage", "k8s-finding → " + hit.getAssetType() + ":" + hit.getName());
            links.add(row);
            if (links.size() >= 60) break;
        }
        // Persist graph edges from k8s RBAC/cluster nodes → cloud clusters
        for (CloudAssetEntity k : k8sNodes) {
            for (CloudAssetEntity c : clusters) {
                if (linkIfAbsent(k.getId(), c.getId(), "runs-on")) edges++;
            }
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("matched", matched);
        m.put("clusterAssets", clusters.size());
        m.put("k8sAssets", k8sNodes.size());
        m.put("edgesAdded", edges);
        m.put("links", links);
        return m;
    }

    private boolean linkIfAbsent(UUID from, UUID to, String relation) {
        if (from == null || to == null || from.equals(to)) return false;
        if (edgeRepository.existsByFromAssetIdAndToAssetIdAndRelation(from, to, relation)) return false;
        CloudAssetEdgeEntity edge = new CloudAssetEdgeEntity();
        edge.setId(UUID.randomUUID());
        edge.setFromAssetId(from);
        edge.setToAssetId(to);
        edge.setRelation(relation);
        edgeRepository.save(edge);
        return true;
    }

    private boolean looksK8s(FindingEntity f) {
        String fp = f.getFingerprint() == null ? "" : f.getFingerprint().toLowerCase(Locale.ROOT);
        String eng = f.getEngineUsed() == null ? "" : f.getEngineUsed().toLowerCase(Locale.ROOT);
        String loc = f.getLocation() == null ? "" : f.getLocation().toLowerCase(Locale.ROOT);
        String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
        String tags = f.getComplianceTags() == null ? "" : f.getComplianceTags().toLowerCase(Locale.ROOT);
        return fp.startsWith("k8s|") || eng.contains("k8s") || eng.contains("kubectl") || eng.contains("trivy-k8s")
                || loc.contains("namespace") || title.contains("pod ") || title.contains("privileged")
                || tags.contains("cis-5") || tags.contains("kubernetes");
    }

    private CloudAssetEntity matchCluster(FindingEntity f, List<CloudAssetEntity> clusters) {
        String blob = ((f.getLocation() == null ? "" : f.getLocation()) + " "
                + (f.getTitle() == null ? "" : f.getTitle()) + " "
                + (f.getRawEvidence() == null ? "" : f.getRawEvidence())).toLowerCase(Locale.ROOT);
        CloudAssetEntity best = null;
        int score = 0;
        for (CloudAssetEntity c : clusters) {
            int s = 0;
            if (c.getName() != null && blob.contains(c.getName().toLowerCase(Locale.ROOT))) s += 4;
            if (c.getExternalId() != null && blob.contains(c.getExternalId().toLowerCase(Locale.ROOT))) s += 5;
            if (c.getProvider() != null && blob.contains(c.getProvider().toLowerCase(Locale.ROOT))) s += 1;
            if (s > score) {
                score = s;
                best = c;
            }
        }
        if (best != null) return best;
        // Fallback: single cluster estate
        return clusters.size() == 1 ? clusters.get(0) : null;
    }

    private static boolean isCluster(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.equals("eks") || t.equals("aks") || t.equals("gke")
                || t.contains("eks") || t.contains("aks") || t.contains("gke")
                || t.contains("kubernetes") || t.contains("cluster");
    }
}
