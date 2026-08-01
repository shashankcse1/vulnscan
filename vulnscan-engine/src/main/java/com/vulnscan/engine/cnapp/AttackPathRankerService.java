package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.UUID;

/**
 * Unified ranked attack paths (Wiz-style): public roots → graph hops × findings × agent gaps.
 */
@Service
public class AttackPathRankerService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final FindingRepository findingRepository;
    private final EdrAgentRepository agentRepository;
    private final HostVulnRepository hostVulnRepository;

    public AttackPathRankerService(CloudAssetRepository assetRepository,
                                   CloudAssetEdgeRepository edgeRepository,
                                   FindingRepository findingRepository,
                                   EdrAgentRepository agentRepository,
                                   HostVulnRepository hostVulnRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.findingRepository = findingRepository;
        this.agentRepository = agentRepository;
        this.hostVulnRepository = hostVulnRepository;
    }

    public Map<String, Object> rankedPaths(int limit) {
        return rankedPaths(limit, null);
    }

    public Map<String, Object> rankedPaths(int limit, UUID tenantId) {
        int cap = Math.max(5, Math.min(limit, 50));
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        Set<UUID> assetIds = new LinkedHashSet<>();
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets) {
            byId.put(a.getId(), a);
            assetIds.add(a.getId());
        }
        List<CloudAssetEdgeEntity> edges = edgeRepository.findAll().stream()
                .filter(e -> assetIds.contains(e.getFromAssetId()) && assetIds.contains(e.getToAssetId()))
                .toList();

        Map<UUID, List<EdgeHop>> adj = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edges) {
            String rel = e.getRelation() == null ? "" : e.getRelation();
            if (!relevant(rel)) continue;
            adj.computeIfAbsent(e.getFromAssetId(), k -> new ArrayList<>())
                    .add(new EdgeHop(e.getToAssetId(), rel));
            adj.computeIfAbsent(e.getToAssetId(), k -> new ArrayList<>())
                    .add(new EdgeHop(e.getFromAssetId(), rel));
        }

        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        Set<String> agents = new LinkedHashSet<>();
        for (EdrAgentEntity a : agentRepository.findAll()) {
            if (a.getHostname() != null) agents.add(a.getHostname().toLowerCase(Locale.ROOT));
        }

        List<Map<String, Object>> paths = new ArrayList<>();
        for (CloudAssetEntity root : assets) {
            if (!root.isPublicExposure()) continue;
            bfs(root, byId, adj, findings, agents, paths);
            if (paths.size() >= cap * 4) break;
        }

        paths.sort(Comparator.comparingInt(p -> -((Number) p.get("score")).intValue()));
        if (paths.size() > cap) paths = new ArrayList<>(paths.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("paths", paths);
        out.put("count", paths.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("scoredFrom", "public × opens/assumes/runs-on × identity × data × findings × agent gaps");
        return out;
    }

    private List<CloudAssetEntity> loadAssets(UUID tenantId) {
        return tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private void bfs(CloudAssetEntity root, Map<UUID, CloudAssetEntity> byId,
                     Map<UUID, List<EdgeHop>> adj, List<FindingEntity> findings,
                     Set<String> agents, List<Map<String, Object>> out) {
        record State(UUID id, List<String> path, List<UUID> assetOrder, List<String> relations,
                     Set<UUID> visited, int depth) {}
        Queue<State> q = new ArrayDeque<>();
        List<String> start = List.of("internet", label(root));
        List<UUID> rootOrder = List.of(root.getId());
        q.add(new State(root.getId(), start, rootOrder, List.of(), Set.of(root.getId()), 0));
        out.add(score(root.getId(), start, rootOrder, List.of(), Set.of(root.getId()), byId, findings, agents));

        while (!q.isEmpty() && out.size() < 100) {
            State s = q.poll();
            if (s.depth >= 4) continue;
            for (EdgeHop hop : adj.getOrDefault(s.id, List.of())) {
                if (s.visited.contains(hop.to)) continue;
                CloudAssetEntity next = byId.get(hop.to);
                if (next == null) continue;
                List<String> path = new ArrayList<>(s.path);
                path.add(hop.relation);
                path.add(label(next));
                List<UUID> order = new ArrayList<>(s.assetOrder);
                order.add(hop.to);
                List<String> rels = new ArrayList<>(s.relations);
                rels.add(hop.relation);
                Set<UUID> vis = new LinkedHashSet<>(s.visited);
                vis.add(hop.to);
                out.add(score(root.getId(), path, order, rels, vis, byId, findings, agents));
                q.add(new State(hop.to, path, order, rels, vis, s.depth + 1));
            }
        }
    }

    private Map<String, Object> score(UUID rootId, List<String> path, List<UUID> assetOrder,
                                      List<String> relations, Set<UUID> nodes,
                                      Map<UUID, CloudAssetEntity> byId,
                                      List<FindingEntity> findings, Set<String> agents) {
        int score = 40;
        List<String> signals = new ArrayList<>();
        signals.add("public-entry");
        if (path.stream().anyMatch(s -> s.startsWith("opens:"))) {
            score += 25;
            signals.add("open-port");
        }
        if (path.stream().anyMatch(s -> s.contains("reaches-data") || s.startsWith("s3:")
                || s.startsWith("rds:") || s.startsWith("storage:") || s.startsWith("gcs:")
                || s.contains("contains-sensitive"))) {
            score += 20;
            signals.add("reaches-data");
        }
        if (path.stream().anyMatch(s -> s.contains("can-access") || s.contains("admin-of")
                || s.equals("assumes") || s.startsWith("iam-") || s.contains("managed-identity")
                || s.contains("service-account") || s.contains("entra")
                || s.equals("can-read-secret") || s.equals("can-decrypt"))) {
            score += 18;
            signals.add("identity");
        }
        if (path.stream().anyMatch(s -> s.equals("peers") || s.equals("routes-via")
                || s.equals("privatelink-to"))) {
            score += 12;
            signals.add("network-lateral");
        }
        if (path.stream().anyMatch(s -> s.contains("secret:") || s.contains("kms-key")
                || s.equals("can-read-secret"))) {
            score += 14;
            signals.add("secrets");
        }
        if (path.stream().anyMatch(s -> s.equals("runs-on") || s.contains("clusterrole")
                || s.contains("eks:") || s.contains("aks:") || s.contains("gke:")
                || s.contains("cluster-admin"))) {
            score += 15;
            signals.add("k8s-workload");
        }
        if (path.stream().anyMatch(s -> s.equals("uses-image") || s.contains("container-image"))) {
            score += 8;
            signals.add("image-lineage");
        }
        if (path.stream().anyMatch(s -> s.equals("isolates") || s.contains("LATERAL")
                || s.contains("no-netpol"))) {
            score += 12;
            signals.add("lateral-k8s");
        }

        boolean agentGap = false;
        boolean criticalFinding = false;
        boolean classified = false;
        int hostVulns = 0;
        for (UUID id : nodes) {
            CloudAssetEntity a = byId.get(id);
            if (a == null) continue;
            String host = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
            boolean covered = agents.stream().anyMatch(h -> !h.isBlank() && (host.contains(h) || h.equals(host)));
            if (isCompute(a.getAssetType()) && a.isPublicExposure() && !covered) agentGap = true;
            hostVulns += hostVulnRepository.findByHostnameIgnoreCase(
                    a.getName() == null ? "" : a.getName()).size();
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
            if (tags.contains("classification") || tags.contains("\"pii\"") || tags.contains("\"pci\"")) {
                classified = true;
            }
            if (tags.contains("\"agentless\"") || tags.contains("agentlessfindingcount")) {
                score += 12;
                signals.add("agentless-bound");
                if (tags.contains("critical") || tags.contains("\"lastagentlessseverity\":\"critical\"")) {
                    score += 8;
                    signals.add("agentless-critical");
                }
            }
            if (tags.contains("\"imageagentless\"") || tags.contains("imagecvecount")
                    || tags.contains("runsvulnerableimage")) {
                score += 14;
                signals.add("image-agentless");
                if (tags.contains("\"lastimageseverity\":\"critical\"") || tags.contains("runskevimage")) {
                    score += 10;
                    signals.add("image-cve-critical");
                }
            }
            if (tags.contains("\"snapshotagentless\"") || tags.contains("hasattacheddisk")
                    || tags.contains("snapshotfscve") || tags.contains("unencrypteddiskattached")) {
                score += 12;
                signals.add("snapshot-agentless");
                if (tags.contains("unencrypteddiskattached") || tags.contains("\"lastsnapshotseverity\":\"critical\"")) {
                    score += 10;
                    signals.add("snapshot-disk-critical");
                }
            }
            // digest-indexed HostVuln (Phase B image CVEs)
            String dig = a.getExternalId() == null ? "" : a.getExternalId().toLowerCase(Locale.ROOT);
            if (dig.startsWith("sha256:") || (a.getAssetType() != null
                    && a.getAssetType().toLowerCase(Locale.ROOT).contains("container-image"))) {
                int imgCves = hostVulnRepository.findByHostnameIgnoreCase(dig).size();
                if (imgCves == 0 && a.getName() != null) {
                    imgCves = hostVulnRepository.findByHostnameIgnoreCase(a.getName()).size();
                }
                if (imgCves > 0) {
                    score += Math.min(18, imgCves * 3);
                    signals.add("image-cves:" + imgCves);
                }
            }
            String ext = a.getExternalId() == null ? "" : a.getExternalId().toLowerCase(Locale.ROOT);
            String name = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
            for (FindingEntity f : findings) {
                if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
                String loc = (f.getLocation() == null ? "" : f.getLocation()).toLowerCase(Locale.ROOT);
                String title = (f.getTitle() == null ? "" : f.getTitle()).toLowerCase(Locale.ROOT);
                String sub = f.getSubCategory() == null ? "" : f.getSubCategory();
                if (sub.contains("CLUSTER_ADMIN") || sub.contains("K8S_")) {
                    if (title.contains(name) || loc.contains(ext) || path.stream().anyMatch(p -> p.contains("k8s"))) {
                        score += 10;
                        signals.add("k8s-rbac-finding");
                    }
                }
                if ((!ext.isBlank() && (loc.contains(ext) || title.contains(ext)))
                        || (!name.isBlank() && name.length() > 2 && (loc.contains(name) || title.contains(name)))) {
                    if (f.getSeverity() == Severity.CRITICAL) criticalFinding = true;
                    score += Math.min(15, Math.max(1, f.getRiskScore() / 15));
                }
            }
        }
        if (classified) {
            score += 15;
            signals.add("classified-data");
        }
        if (agentGap) {
            score += 20;
            signals.add("no-agent");
        }
        if (criticalFinding) {
            score += 25;
            signals.add("critical-finding");
        }
        if (hostVulns > 0) {
            score += Math.min(15, hostVulns * 3);
            signals.add("host-cves:" + hostVulns);
        }
        score = Math.min(100, score);

        LinkedHashSet<String> owners = new LinkedHashSet<>();
        for (UUID id : nodes) {
            CloudAssetEntity a = byId.get(id);
            if (a == null) continue;
            owners.addAll(ownersFromTags(a.getTagsJson()));
            String name = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
            String ext = a.getExternalId() == null ? "" : a.getExternalId().toLowerCase(Locale.ROOT);
            for (FindingEntity f : findings) {
                if (f.getAssignee() == null || f.getAssignee().isBlank()) continue;
                String loc = (f.getLocation() == null ? "" : f.getLocation()).toLowerCase(Locale.ROOT);
                String title = (f.getTitle() == null ? "" : f.getTitle()).toLowerCase(Locale.ROOT);
                if ((!name.isBlank() && (loc.contains(name) || title.contains(name)))
                        || (!ext.isBlank() && (loc.contains(ext) || title.contains(ext)))) {
                    owners.add(f.getAssignee().trim());
                }
            }
        }

        List<Map<String, Object>> hopDetails = new ArrayList<>();
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("kind", "entry");
        entry.put("label", "internet");
        hopDetails.add(entry);
        for (int i = 0; i < assetOrder.size(); i++) {
            if (i > 0 && i - 1 < relations.size()) {
                Map<String, Object> edge = new LinkedHashMap<>();
                edge.put("kind", "edge");
                edge.put("relation", relations.get(i - 1));
                hopDetails.add(edge);
            }
            UUID aid = assetOrder.get(i);
            CloudAssetEntity a = byId.get(aid);
            Map<String, Object> node = new LinkedHashMap<>();
            node.put("kind", "asset");
            node.put("assetId", aid.toString());
            node.put("label", a == null ? "?" : label(a));
            node.put("name", a == null ? null : a.getName());
            node.put("type", a == null ? null : a.getAssetType());
            node.put("provider", a == null ? null : a.getProvider());
            node.put("public", a != null && a.isPublicExposure());
            List<String> nodeSignals = new ArrayList<>();
            if (a != null && a.isPublicExposure()) nodeSignals.add("public");
            if (a != null && isCompute(a.getAssetType())) {
                String host = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
                boolean covered = agents.stream().anyMatch(h -> !h.isBlank() && (host.contains(h) || h.equals(host)));
                if (!covered) nodeSignals.add("no-agent");
            }
            node.put("signals", nodeSignals);
            hopDetails.add(node);
        }

        List<Map<String, Object>> findingRefs = new ArrayList<>();
        for (UUID id : assetOrder) {
            CloudAssetEntity a = byId.get(id);
            if (a == null) continue;
            String host = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
            String ext = a.getExternalId() == null ? "" : a.getExternalId().toLowerCase(Locale.ROOT);
            for (FindingEntity f : findings) {
                if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
                String loc = (f.getLocation() == null ? "" : f.getLocation()).toLowerCase(Locale.ROOT);
                String title = (f.getTitle() == null ? "" : f.getTitle()).toLowerCase(Locale.ROOT);
                if ((!ext.isBlank() && (loc.contains(ext) || title.contains(ext)))
                        || (!host.isBlank() && host.length() > 2 && (loc.contains(host) || title.contains(host)))) {
                    Map<String, Object> ref = new LinkedHashMap<>();
                    ref.put("findingId", f.getId().toString());
                    ref.put("title", f.getTitle());
                    ref.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
                    ref.put("assetId", id.toString());
                    ref.put("scanJobId", f.getScanJob() == null ? null : f.getScanJob().getId().toString());
                    findingRefs.add(ref);
                    if (findingRefs.size() >= 12) break;
                }
            }
            if (findingRefs.size() >= 12) break;
        }

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rootAssetId", rootId.toString());
        m.put("path", path);
        m.put("hops", Math.max(0, assetOrder.size() - 1));
        m.put("hopDetails", hopDetails);
        m.put("findingRefs", findingRefs);
        m.put("score", score);
        m.put("severity", score >= 80 ? "CRITICAL" : score >= 60 ? "HIGH" : "MEDIUM");
        m.put("signals", signals.stream().distinct().toList());
        m.put("rationale", String.join(", ", signals.stream().distinct().toList()));
        m.put("owners", List.copyOf(owners));
        m.put("assignee", owners.isEmpty() ? null : owners.iterator().next());
        return m;
    }

    /** Parse owner/owners/team from asset tags JSON (best-effort). */
    public static List<String> ownersFromTags(String tagsJson) {
        if (tagsJson == null || tagsJson.isBlank()) return List.of();
        String lower = tagsJson.toLowerCase(Locale.ROOT);
        LinkedHashSet<String> out = new LinkedHashSet<>();
        for (String key : List.of("\"owner\"", "\"owners\"", "\"team\"", "\"ownerhint\"")) {
            int idx = lower.indexOf(key);
            if (idx < 0) continue;
            int colon = tagsJson.indexOf(':', idx);
            if (colon < 0) continue;
            int q1 = tagsJson.indexOf('"', colon + 1);
            if (q1 < 0) continue;
            int q2 = tagsJson.indexOf('"', q1 + 1);
            if (q2 < 0) continue;
            String raw = tagsJson.substring(q1 + 1, q2).trim();
            if (raw.isBlank()) continue;
            for (String part : raw.split("[,;\\s]+")) {
                String t = part.trim();
                if (!t.isBlank() && !t.equalsIgnoreCase("null")) out.add(t);
            }
        }
        return List.copyOf(out);
    }

    private static boolean relevant(String rel) {
        return rel.startsWith("opens:") || rel.contains("exposed") || rel.contains("can-access")
                || rel.contains("reaches") || rel.contains("admin") || rel.equals("uses-sg")
                || rel.equals("exposes") || rel.equals("controls") || rel.equals("assumes")
                || rel.equals("runs-on") || rel.equals("uses-image") || rel.equals("isolates")
                || rel.equals("contains-sensitive") || rel.equals("contains")
                || rel.equals("peers") || rel.equals("routes-via") || rel.equals("privatelink-to")
                || rel.equals("can-read-secret") || rel.equals("can-decrypt")
                || rel.equals("deployed-as") || rel.equals("built-as")
                || rel.equals("attached-to") || rel.equals("snapshot-of") || rel.equals("contains-image");
    }

    private static String label(CloudAssetEntity a) {
        return (a.getAssetType() == null ? "?" : a.getAssetType()) + ":" + a.getName();
    }

    private static boolean isCompute(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.contains("ec2") || t.equals("vm") || t.equals("gce") || t.contains("instance")
                || t.contains("eks") || t.contains("aks") || t.contains("gke") || t.contains("ecs")
                || t.equals("cluster") || t.contains("lambda");
    }

    private record EdgeHop(UUID to, String relation) {}
}
