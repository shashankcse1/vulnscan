package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.core.spi.FindingDraft;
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
 * Path-aware toxic combos: walk inventory graph from public roots and emit TOXIC_COMBO when
 * open-port + identity + sensitive/secret (+ CVE/agent-gap/Falco) co-locate on one path.
 */
@Service
public class PathToxicComboService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final HostVulnRepository hostVulnRepository;
    private final EdrAgentRepository agentRepository;
    private final EdrSyncedAssetRepository syncedAssetRepository;
    private final FindingRepository findingRepository;

    public PathToxicComboService(CloudAssetRepository assetRepository,
                                 CloudAssetEdgeRepository edgeRepository,
                                 HostVulnRepository hostVulnRepository,
                                 EdrAgentRepository agentRepository,
                                 EdrSyncedAssetRepository syncedAssetRepository,
                                 FindingRepository findingRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.hostVulnRepository = hostVulnRepository;
        this.agentRepository = agentRepository;
        this.syncedAssetRepository = syncedAssetRepository;
        this.findingRepository = findingRepository;
    }

    public List<FindingDraft> evaluate() {
        return evaluate(null);
    }

    @SuppressWarnings("unchecked")
    public List<FindingDraft> evaluate(UUID tenantId) {
        return (List<FindingDraft>) evaluateInternal(tenantId).get("drafts");
    }

    /**
     * Structured toxic-path report for enrich API / Issues (includes hopDetails + signals).
     */
    public Map<String, Object> evaluateReport(UUID tenantId) {
        Map<String, Object> raw = evaluateInternal(tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) raw.get("items");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("toxicPaths", items);
        out.put("count", items.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "path-aware toxic combos: open-port × identity × data/secret/CVE/agent-gap/falco/snapshot/image");
        return out;
    }

    private Map<String, Object> evaluateInternal(UUID tenantId) {
        List<FindingDraft> out = new ArrayList<>();
        List<Map<String, Object>> items = new ArrayList<>();
        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        Set<UUID> assetIds = new LinkedHashSet<>();
        for (CloudAssetEntity a : assets) {
            byId.put(a.getId(), a);
            assetIds.add(a.getId());
        }

        Map<UUID, List<Hop>> adj = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!assetIds.contains(e.getFromAssetId()) || !assetIds.contains(e.getToAssetId())) continue;
            String rel = e.getRelation() == null ? "" : e.getRelation();
            if (!relevant(rel)) continue;
            adj.computeIfAbsent(e.getFromAssetId(), k -> new ArrayList<>())
                    .add(new Hop(e.getToAssetId(), rel));
            adj.computeIfAbsent(e.getToAssetId(), k -> new ArrayList<>())
                    .add(new Hop(e.getFromAssetId(), rel));
        }

        Set<String> agents = new LinkedHashSet<>();
        for (EdrAgentEntity a : agentRepository.findAll()) {
            if (a.getHostname() != null) agents.add(a.getHostname().toLowerCase(Locale.ROOT));
        }
        Set<String> falcoHosts = falcoAlertHosts();
        Set<String> osqueryWarnHosts = osqueryWarnHosts();
        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);

        Set<String> seenFp = new LinkedHashSet<>();
        for (CloudAssetEntity root : assets) {
            if (!root.isPublicExposure()) continue;
            bfs(root, byId, adj, agents, falcoHosts, osqueryWarnHosts, findings, out, items, seenFp);
            if (out.size() >= 40) break;
        }
        Map<String, Object> pack = new LinkedHashMap<>();
        pack.put("drafts", out);
        pack.put("items", items);
        return pack;
    }

    private void bfs(CloudAssetEntity root, Map<UUID, CloudAssetEntity> byId,
                     Map<UUID, List<Hop>> adj, Set<String> agents, Set<String> falcoHosts,
                     Set<String> osqueryWarnHosts, List<FindingEntity> findings,
                     List<FindingDraft> out, List<Map<String, Object>> items, Set<String> seenFp) {
        boolean rootOpen = adj.getOrDefault(root.getId(), List.of()).stream()
                .anyMatch(h -> h.rel.startsWith("opens:") || h.rel.contains("exposed"));
        boolean rootIdentity = adj.getOrDefault(root.getId(), List.of()).stream()
                .anyMatch(h -> h.rel.equals("assumes") || h.rel.contains("admin")
                        || h.rel.contains("can-access") || h.rel.contains("can-read-secret")
                        || h.rel.contains("can-decrypt"));
        Queue<PathState> q = new ArrayDeque<>();
        q.add(new PathState(root.getId(), List.of("internet", label(root)), List.of(root.getId()), List.of(),
                Set.of(root.getId()), 0, rootOpen, rootIdentity, isSensitive(root), isSecret(root)));

        while (!q.isEmpty() && out.size() < 40) {
            PathState s = q.poll();
            CloudAssetEntity node = byId.get(s.id);
            String host = node == null || node.getName() == null ? "" : node.getName();
            boolean agentGap = node != null && isCompute(node.getAssetType()) && node.isPublicExposure()
                    && !agentCovered(node, agents);
            boolean critCve = node != null && hostVulnRepository.findByHostnameIgnoreCase(host).stream()
                    .anyMatch(h -> "CRITICAL".equalsIgnoreCase(h.getSeverity())
                            || "HIGH".equalsIgnoreCase(h.getSeverity()));

            boolean vulnImage = node != null && isVulnerableImage(node);
            boolean runsVulnImage = node != null && runsVulnerableImage(node);
            boolean snapRisk = hasSnapshotRisk(node) || hasSnapshotRisk(root);
            boolean falcoAlert = node != null && (falcoOnHost(host, falcoHosts)
                    || falcoOnHost(root.getName(), falcoHosts));
            boolean osqueryListen = node != null && (falcoOnHost(host, osqueryWarnHosts)
                    || falcoOnHost(root.getName(), osqueryWarnHosts));

            List<String> signals = new ArrayList<>();
            if (s.openPort) signals.add("open-port");
            if (s.identity) signals.add("identity");
            if (s.sensitive) signals.add("classified-data");
            if (s.secret) signals.add("secret");
            if (agentGap) signals.add("no-agent");
            if (critCve) signals.add("host-cve");
            if (vulnImage || runsVulnImage) signals.add("image-cve");
            if (snapRisk) signals.add("snapshot-disk");
            if (falcoAlert) signals.add("falco-alert");
            if (osqueryListen) signals.add("osquery-listen");

            if (s.openPort && s.identity && (s.sensitive || s.secret)) {
                emitOnce(out, items, seenFp, root, s, signals, byId, findings,
                        "Graph toxic path: public → open-port → identity → "
                                + (s.sensitive ? "classified-data" : "secret"),
                        "path|open|iam|data|" + root.getExternalId());
            } else if (s.openPort && critCve) {
                emitOnce(out, items, seenFp, root, s, signals, byId, findings,
                        "Graph toxic path: open-port + agentless/host CVE",
                        "path|open|cve|" + root.getExternalId());
            } else if (root.isPublicExposure() && falcoAlert && agentGap) {
                emitOnce(out, items, seenFp, root, s, signals, byId, findings,
                        "Graph toxic path: public compute + Falco alert + no EDR agent",
                        "path|pub|falco|agent|" + root.getExternalId());
            } else if (root.isPublicExposure() && falcoAlert && (s.openPort || s.identity)) {
                emitOnce(out, items, seenFp, root, s, signals, byId, findings,
                        "Graph toxic path: public compute + Falco runtime alert",
                        "path|pub|falco|" + root.getExternalId());
            } else if (root.isPublicExposure() && osqueryListen && (s.openPort || s.identity)) {
                emitOnce(out, items, seenFp, root, s, signals, byId, findings,
                        "Graph toxic path: public compute + sensitive listener (osquery)",
                        "path|pub|osquery|" + root.getExternalId());
            } else if (root.isPublicExposure() && (vulnImage || runsVulnImage) && (s.openPort || s.identity)) {
                emitOnce(out, items, seenFp, root, s, signals, byId, findings,
                        "Graph toxic path: public workload + vulnerable container image",
                        "path|pub|image-cve|" + root.getExternalId());
            } else if (root.isPublicExposure() && snapRisk) {
                emitOnce(out, items, seenFp, root, s, signals, byId, findings,
                        "Graph toxic path: public compute + snapshot/disk risk",
                        "path|pub|snapshot|" + root.getExternalId());
            } else if (root.isPublicExposure() && s.identity && agentGap) {
                emitOnce(out, items, seenFp, root, s, signals, byId, findings,
                        "Graph toxic path: public compute + privileged identity + no agent",
                        "path|pub|iam|agent|" + root.getExternalId());
            } else if (root.isPublicExposure() && s.openPort && agentGap) {
                emitOnce(out, items, seenFp, root, s, signals, byId, findings,
                        "Graph toxic path: public + open-port + no EDR agent",
                        "path|pub|open|agent|" + root.getExternalId());
            }

            if (s.depth >= 4) continue;
            for (Hop hop : adj.getOrDefault(s.id, List.of())) {
                if (s.visited.contains(hop.to)) continue;
                CloudAssetEntity next = byId.get(hop.to);
                if (next == null) continue;
                List<String> path = new ArrayList<>(s.path);
                path.add(hop.rel);
                path.add(label(next));
                List<UUID> order = new ArrayList<>(s.assetOrder);
                order.add(hop.to);
                List<String> rels = new ArrayList<>(s.relations);
                rels.add(hop.rel);
                Set<UUID> vis = new LinkedHashSet<>(s.visited);
                vis.add(hop.to);
                q.add(new PathState(hop.to, path, order, rels, vis, s.depth + 1,
                        s.openPort || hop.rel.startsWith("opens:"),
                        s.identity || hop.rel.equals("assumes") || hop.rel.contains("admin")
                                || hop.rel.contains("can-access") || hop.rel.contains("can-read-secret")
                                || hop.rel.contains("can-decrypt"),
                        s.sensitive || isSensitive(next) || hop.rel.contains("contains-sensitive"),
                        s.secret || isSecret(next) || hop.rel.contains("can-read-secret")));
            }
        }
    }

    private void emitOnce(List<FindingDraft> out, List<Map<String, Object>> items, Set<String> seenFp,
                          CloudAssetEntity root, PathState s, List<String> signals,
                          Map<UUID, CloudAssetEntity> byId, List<FindingEntity> findings,
                          String title, String fp) {
        if (fp != null && !seenFp.add(fp)) return;
        String pathStr = String.join(" → ", s.path);
        out.add(toxic(title, pathStr, fp));
        List<Map<String, Object>> hopDetails = new ArrayList<>();
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("kind", "entry");
        entry.put("label", "internet");
        hopDetails.add(entry);
        for (int i = 0; i < s.assetOrder.size(); i++) {
            if (i > 0 && i - 1 < s.relations.size()) {
                Map<String, Object> edge = new LinkedHashMap<>();
                edge.put("kind", "edge");
                edge.put("relation", s.relations.get(i - 1));
                hopDetails.add(edge);
            }
            UUID aid = s.assetOrder.get(i);
            CloudAssetEntity a = byId.get(aid);
            Map<String, Object> node = new LinkedHashMap<>();
            node.put("kind", "asset");
            node.put("assetId", aid.toString());
            node.put("label", a == null ? null : label(a));
            node.put("name", a == null ? null : a.getName());
            node.put("type", a == null ? null : a.getAssetType());
            hopDetails.add(node);
        }
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("title", title);
        item.put("severity", "CRITICAL");
        item.put("category", "TOXIC_COMBO");
        item.put("type", "TOXIC_COMBO_PATH");
        item.put("rootAssetId", root.getId().toString());
        item.put("assetId", root.getId().toString());
        item.put("path", s.path);
        item.put("hopDetails", hopDetails);
        item.put("signals", signals.stream().distinct().toList());
        item.put("rationale", String.join(", ", signals.stream().distinct().toList()));
        item.put("fingerprint", fp);
        item.put("findingRefs", findingRefs(s.assetOrder, byId, findings));
        List<String> owners = AttackPathRankerService.ownersFromTags(root.getTagsJson());
        item.put("owners", owners);
        item.put("assignee", owners.isEmpty() ? null : owners.get(0));
        items.add(item);
    }

    /**
     * Best-effort finding evidence for a toxic path: open (non-terminal) findings whose
     * location/title mention the root asset's name or external id (same pattern as
     * {@link AttackPathRankerService}), capped small since this runs per-emitted path.
     */
    private static List<Map<String, Object>> findingRefs(List<UUID> assetOrder,
                                                          Map<UUID, CloudAssetEntity> byId,
                                                          List<FindingEntity> findings) {
        List<Map<String, Object>> refs = new ArrayList<>();
        if (findings == null || findings.isEmpty()) return refs;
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
                    refs.add(ref);
                    if (refs.size() >= 8) break;
                }
            }
            if (refs.size() >= 8) break;
        }
        return refs;
    }

    private FindingDraft toxic(String title, String path, String fp) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription("Path-aware toxic combination on security graph: " + path)
                .setSeverity(Severity.CRITICAL)
                .setCategory(FindingCategory.CORRELATION)
                .setSubCategory("TOXIC_COMBO_PATH")
                .setLocation(path.length() > 500 ? path.substring(0, 500) : path)
                .setComplianceTags("CNAPP|WIZ|TOXIC_COMBO|GRAPH")
                .setRemediation("Break the path: close open ports, remove standing admin, restrict secret/data access.")
                .setEngineUsed("path-toxic@0.2")
                .setRawTool("path-toxic")
                .setFingerprint(fp);
    }

    private static boolean relevant(String rel) {
        return rel.startsWith("opens:") || rel.contains("exposed") || rel.contains("can-access")
                || rel.contains("reaches") || rel.contains("admin") || rel.equals("assumes")
                || rel.equals("runs-on") || rel.equals("uses-image") || rel.equals("peers")
                || rel.equals("routes-via") || rel.equals("privatelink-to")
                || rel.equals("can-read-secret") || rel.equals("can-decrypt")
                || rel.equals("contains-sensitive") || rel.equals("isolates")
                || rel.equals("attached-to") || rel.equals("snapshot-of");
    }

    private static boolean isSensitive(CloudAssetEntity a) {
        String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
        String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
        String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
        return tags.contains("classification") || tags.contains("\"pii\"") || meta.contains("classification")
                || type.contains("s3") && a.isPublicExposure();
    }

    private static boolean isSecret(CloudAssetEntity a) {
        String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
        return type.contains("secret") || type.contains("kms") || type.contains("ssm")
                || type.contains("keyvault");
    }

    private static boolean isCompute(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.contains("ec2") || t.equals("vm") || t.equals("gce") || t.contains("eks")
                || t.contains("ecs") || t.contains("lambda");
    }

    private static boolean agentCovered(CloudAssetEntity a, Set<String> agents) {
        String host = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
        return agents.stream().anyMatch(h -> !h.isBlank() && (host.contains(h) || h.equals(host)));
    }

    private Set<String> falcoAlertHosts() {
        Set<String> hosts = new LinkedHashSet<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("falco")) {
            if (!("critical".equalsIgnoreCase(a.getStatus()) || "high".equalsIgnoreCase(a.getStatus()))) {
                continue;
            }
            String name = a.getName() == null ? "" : a.getName();
            if (name.contains(" @ ")) {
                hosts.add(name.substring(name.lastIndexOf(" @ ") + 3).trim().toLowerCase(Locale.ROOT));
            } else if (!name.isBlank()) {
                hosts.add(name.toLowerCase(Locale.ROOT));
            }
        }
        return hosts;
    }

    private static boolean falcoOnHost(String host, Set<String> falcoHosts) {
        if (host == null || host.isBlank() || falcoHosts.isEmpty()) return false;
        String h = host.toLowerCase(Locale.ROOT);
        return falcoHosts.stream().anyMatch(f -> !f.isBlank() && (h.contains(f) || f.contains(h)));
    }

    /** Hosts with an osquery-reported sensitive listener (status=warn) — contributes "osquery-listen" like Falco. */
    private Set<String> osqueryWarnHosts() {
        Set<String> hosts = new LinkedHashSet<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("osquery")) {
            if (!"warn".equalsIgnoreCase(a.getStatus())) continue;
            String name = a.getName() == null ? "" : a.getName();
            if (name.contains(" :")) {
                hosts.add(name.substring(0, name.indexOf(" :")).trim().toLowerCase(Locale.ROOT));
            } else if (!name.isBlank()) {
                hosts.add(name.toLowerCase(Locale.ROOT));
            }
        }
        return hosts;
    }

    private boolean isVulnerableImage(CloudAssetEntity a) {
        String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
        if (!type.contains("container-image") && !(a.getExternalId() != null
                && a.getExternalId().toLowerCase(Locale.ROOT).startsWith("sha256:"))) {
            return false;
        }
        String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
        if (tags.contains("imageagentless") || tags.contains("imagecvecount")) return true;
        String host = a.getExternalId() == null ? a.getName() : a.getExternalId();
        return host != null && hostVulnRepository.findByHostnameIgnoreCase(host).stream()
                .anyMatch(h -> "CRITICAL".equalsIgnoreCase(h.getSeverity())
                        || "HIGH".equalsIgnoreCase(h.getSeverity()) || h.isExploited());
    }

    private static boolean runsVulnerableImage(CloudAssetEntity a) {
        String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
        return tags.contains("runsvulnerableimage") || tags.contains("runskevimage");
    }

    private static boolean hasSnapshotRisk(CloudAssetEntity a) {
        if (a == null) return false;
        String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
        return tags.contains("unencrypteddiskattached") || tags.contains("snapshotfscve")
                || tags.contains("\"lastsnapshotseverity\":\"critical\"")
                || tags.contains("\"lastsnapshotseverity\":\"high\"");
    }

    private static String label(CloudAssetEntity a) {
        return (a.getAssetType() == null ? "?" : a.getAssetType()) + ":" + a.getName();
    }

    private record Hop(UUID to, String rel) {}

    private record PathState(UUID id, List<String> path, List<UUID> assetOrder, List<String> relations,
                             Set<UUID> visited, int depth,
                             boolean openPort, boolean identity, boolean sensitive, boolean secret) {}
}
