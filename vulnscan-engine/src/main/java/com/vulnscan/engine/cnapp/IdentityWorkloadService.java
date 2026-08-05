package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import com.vulnscan.engine.external.KyvernoCatalogSyncService;
import com.vulnscan.engine.external.KubescapeCatalogSyncService;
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
 * Identity + workload advanced pack: privilege escalation, cross-account trusts,
 * orphaned NHI cleanup, container escape risk, K8s admission/network gaps.
 */
@Service
public class IdentityWorkloadService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final CiemEntitlementService ciemEntitlementService;
    private final KyvernoCatalogSyncService kyvernoCatalogSync;
    private final KubescapeCatalogSyncService kubescapeCatalogSync;

    public IdentityWorkloadService(CloudAssetRepository assetRepository,
                                   CloudAssetEdgeRepository edgeRepository,
                                   CiemEntitlementService ciemEntitlementService,
                                   KyvernoCatalogSyncService kyvernoCatalogSync,
                                   KubescapeCatalogSyncService kubescapeCatalogSync) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.ciemEntitlementService = ciemEntitlementService;
        this.kyvernoCatalogSync = kyvernoCatalogSync;
        this.kubescapeCatalogSync = kubescapeCatalogSync;
    }

    /** 11) Privilege escalation paths (assumes → admin-of chains). */
    public Map<String, Object> privilegeEscalation(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<CloudAssetEntity> assets = assets(tenantId);
        Map<UUID, CloudAssetEntity> byId = index(assets);
        Set<UUID> ids = byId.keySet();
        Map<UUID, List<Hop>> adj = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!ids.contains(e.getFromAssetId()) || !ids.contains(e.getToAssetId())) continue;
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!(rel.contains("assumes") || rel.contains("admin-of") || rel.contains("can-access"))) continue;
            adj.computeIfAbsent(e.getFromAssetId(), k -> new ArrayList<>())
                    .add(new Hop(e.getToAssetId(), e.getRelation()));
        }
        List<Map<String, Object>> paths = new ArrayList<>();
        for (CloudAssetEntity start : ciemEntitlementService.listIdentityAssets(tenantId)) {
            Queue<State> q = new ArrayDeque<>();
            q.add(new State(start.getId(), List.of(label(start)), List.of(), Set.of(start.getId())));
            while (!q.isEmpty() && paths.size() < cap) {
                State cur = q.poll();
                if (cur.labels.size() > 5) continue;
                boolean reachedAdmin = cur.rels.stream().anyMatch(r ->
                        r.toLowerCase(Locale.ROOT).contains("admin"));
                if (reachedAdmin && cur.labels.size() > 1) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("from", label(start));
                    row.put("path", cur.labels);
                    row.put("relations", cur.rels);
                    row.put("hops", cur.labels.size() - 1);
                    row.put("severity", "CRITICAL");
                    row.put("riskScore", Math.min(100, 50 + cur.labels.size() * 10));
                    paths.add(row);
                }
                for (Hop h : adj.getOrDefault(cur.id, List.of())) {
                    if (cur.seen.contains(h.to)) continue;
                    List<String> labels = new ArrayList<>(cur.labels);
                    labels.add(label(byId.get(h.to)));
                    List<String> rels = new ArrayList<>(cur.rels);
                    rels.add(h.rel);
                    Set<UUID> seen = new LinkedHashSet<>(cur.seen);
                    seen.add(h.to);
                    q.add(new State(h.to, labels, rels, seen));
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("paths", paths);
        out.put("count", paths.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Privilege escalation BFS over assumes/admin-of/can-access");
        return out;
    }

    /** 12) Cross-account / external trust risk. */
    public Map<String, Object> crossAccountTrusts(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> rows = new ArrayList<>();
        int trusts = 0;
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!(rel.contains("trust") || rel.contains("external") || rel.contains("cross-account")
                    || rel.contains("federat"))) continue;
            trusts++;
            if (rows.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("fromAssetId", e.getFromAssetId().toString());
            row.put("toAssetId", e.getToAssetId().toString());
            row.put("relation", e.getRelation());
            row.put("severity", rel.contains("admin") ? "CRITICAL" : "HIGH");
            rows.add(row);
        }
        for (CloudAssetEntity a : ciemEntitlementService.listIdentityAssets(tenantId)) {
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
            if (!(meta.contains("externalid") || meta.contains("federated")
                    || meta.contains("cross-account") || meta.contains("\"principal\":\"*\""))) continue;
            trusts++;
            if (rows.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("assetId", a.getId().toString());
            row.put("name", a.getName());
            row.put("type", a.getAssetType());
            row.put("provider", a.getProvider());
            row.put("issue", "External/federated/cross-account trust signal in metadata");
            row.put("severity", meta.contains("\"principal\":\"*\"") ? "CRITICAL" : "HIGH");
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("trustSignals", trusts);
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Cross-account / federated trust cues from graph + CIEM metadata");
        return out;
    }

    /** 13) Orphaned / unused NHI cleanup candidates. */
    public Map<String, Object> orphanedIdentities(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> rows = new ArrayList<>();
        int orphaned = 0;
        Set<UUID> referenced = new LinkedHashSet<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            referenced.add(e.getFromAssetId());
            referenced.add(e.getToAssetId());
        }
        for (CloudAssetEntity a : ciemEntitlementService.listIdentityAssets(tenantId)) {
            boolean nhi = isNhi(a.getAssetType()) || NhiClassifier.isAgentic(a);
            boolean unused = isUnused(a);
            boolean noEdges = !referenced.contains(a.getId());
            if (!(nhi && (unused || noEdges))) continue;
            orphaned++;
            if (rows.size() >= cap) continue;
            List<String> owners = NhiClassifier.owners(a);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("assetId", a.getId().toString());
            row.put("name", a.getName());
            row.put("type", a.getAssetType());
            row.put("provider", a.getProvider());
            row.put("unused", unused);
            row.put("noGraphEdges", noEdges);
            row.put("ownerless", owners.isEmpty());
            row.put("owners", owners);
            row.put("lifecycle", NhiClassifier.lifecycleStatus(a, !noEdges));
            row.put("agentic", NhiClassifier.isAgentic(a));
            row.put("severity", unused && noEdges ? "HIGH" : "MEDIUM");
            row.put("recommendation", "Review and delete/disable unused non-human identity");
            row.put("recommendations", NhiClassifier.recommendations(a, !noEdges, false));
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("orphaned", orphaned);
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Orphaned/unused NHI cleanup candidates");
        return out;
    }

    /** 14) Container escape risk (privileged / hostPath / capabilities). */
    public Map<String, Object> containerEscapeRisk(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> rows = new ArrayList<>();
        int risky = 0;
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!isWorkload(a.getAssetType())) continue;
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
            boolean privileged = meta.contains("\"privileged\":true") || tags.contains("privileged");
            boolean hostPath = meta.contains("hostpath") || meta.contains("hostpid")
                    || meta.contains("hostnetwork") || meta.contains("hostipc");
            boolean caps = meta.contains("sys_admin") || meta.contains("cap_sys")
                    || meta.contains("\"allowprivilegeescalation\":true");
            if (!(privileged || hostPath || caps)) continue;
            risky++;
            if (rows.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("assetId", a.getId().toString());
            row.put("name", a.getName());
            row.put("type", a.getAssetType());
            row.put("provider", a.getProvider());
            row.put("privileged", privileged);
            row.put("hostNamespace", hostPath);
            row.put("dangerousCaps", caps);
            row.put("public", a.isPublicExposure());
            row.put("severity", (privileged || hostPath) ? "CRITICAL" : "HIGH");
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("riskyWorkloads", risky);
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Container escape risk from privileged/hostPath/capability metadata");
        return out;
    }

    /** 15) K8s admission / NetworkPolicy gaps. */
    public Map<String, Object> k8sAdmissionGaps(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<CloudAssetEntity> assets = assets(tenantId);
        int clusters = 0;
        int missingNetPol = 0;
        int missingAdmission = 0;
        List<Map<String, Object>> rows = new ArrayList<>();
        for (CloudAssetEntity a : assets) {
            String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
            String name = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
            boolean cluster = type.contains("eks") || type.contains("aks") || type.contains("gke")
                    || type.contains("kubernetes") || type.contains("k8s-cluster")
                    || name.contains("eks") || name.contains("gke") || name.contains("aks");
            if (!cluster) continue;
            clusters++;
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
            boolean hasNetPol = meta.contains("networkpolicy") || tags.contains("networkpolicy")
                    || meta.contains("\"networkpolicies\":true");
            boolean hasAdmission = meta.contains("admission") || meta.contains("opa")
                    || meta.contains("kyverno") || meta.contains("gatekeeper")
                    || tags.contains("admission");
            if (hasNetPol && hasAdmission) continue;
            if (!hasNetPol) missingNetPol++;
            if (!hasAdmission) missingAdmission++;
            if (rows.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("assetId", a.getId().toString());
            row.put("name", a.getName());
            row.put("type", a.getAssetType());
            row.put("provider", a.getProvider());
            row.put("missingNetworkPolicy", !hasNetPol);
            row.put("missingAdmission", !hasAdmission);
            row.put("severity", (!hasNetPol && !hasAdmission) ? "HIGH" : "MEDIUM");
            if (!hasAdmission) {
                row.put("suggestedPolicies", suggestAdmissionPolicies(3));
            }
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("clusters", clusters);
        out.put("missingNetworkPolicy", missingNetPol);
        out.put("missingAdmission", missingAdmission);
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("catalogHints", mergeCatalogHints(
                suggestAdmissionPolicies(3),
                suggestKubescapeControls(3)));
        out.put("tenantId", tid(tenantId));
        out.put("cue", "K8s NetworkPolicy / admission-controller gap heuristics"
                + " + Kyverno/Gatekeeper + Kubescape catalog hints (Wave 121/126)");
        return out;
    }

    /** Wave 121 — advisory Kyverno/Gatekeeper policy names from local catalog cache. */
    private List<Map<String, Object>> suggestAdmissionPolicies(int limit) {
        List<Map<String, Object>> hints = new ArrayList<>();
        if (kyvernoCatalogSync == null) return hints;
        try {
            for (String name : List.of(
                    "disallow-privilege-escalation",
                    "require-run-as-nonroot",
                    "disallow-latest-tag",
                    "k8srequiredlabels",
                    "k8spsphostfilesystem")) {
                if (hints.size() >= limit) break;
                Map<String, Object> lookup = kyvernoCatalogSync.lookup(name, null);
                if (!Boolean.TRUE.equals(lookup.get("found"))) continue;
                Object items = lookup.get("items");
                if (!(items instanceof List<?> list) || list.isEmpty()
                        || !(list.get(0) instanceof Map<?, ?> row)) {
                    continue;
                }
                Map<String, Object> h = new LinkedHashMap<>();
                h.put("policyName", row.get("policyName"));
                h.put("kind", row.get("kind"));
                h.put("severity", row.get("severity"));
                h.put("title", row.get("title"));
                hints.add(h);
            }
        } catch (Exception ignored) {
        }
        return hints;
    }

    /** Wave 126 — advisory Kubescape control ids from local catalog cache. */
    private List<Map<String, Object>> suggestKubescapeControls(int limit) {
        List<Map<String, Object>> hints = new ArrayList<>();
        if (kubescapeCatalogSync == null) return hints;
        try {
            for (String controlId : List.of("C-0001", "C-0017", "C-0034", "C-0041", "C-0050")) {
                if (hints.size() >= limit) break;
                Map<String, Object> lookup = kubescapeCatalogSync.lookup(controlId, null);
                if (!Boolean.TRUE.equals(lookup.get("found"))) continue;
                Object items = lookup.get("items");
                if (!(items instanceof List<?> list) || list.isEmpty()
                        || !(list.get(0) instanceof Map<?, ?> row)) {
                    continue;
                }
                Map<String, Object> h = new LinkedHashMap<>();
                h.put("controlId", row.get("controlId"));
                h.put("category", row.get("category"));
                h.put("severity", row.get("severity"));
                h.put("title", row.get("title"));
                hints.add(h);
            }
        } catch (Exception ignored) {
        }
        return hints;
    }

    private static List<Map<String, Object>> mergeCatalogHints(List<Map<String, Object>> a,
                                                               List<Map<String, Object>> b) {
        List<Map<String, Object>> out = new ArrayList<>(a);
        for (Map<String, Object> row : b) {
            if (out.size() >= 5) break;
            out.add(row);
        }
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

    private static boolean isNhi(String type) {
        return NhiClassifier.isNhiType(type);
    }

    private static boolean isUnused(CloudAssetEntity a) {
        return NhiClassifier.isUnused(a);
    }

    private static boolean isWorkload(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.contains("pod") || t.contains("deployment") || t.contains("ecs")
                || t.contains("container") || t.contains("workload") || t.contains("task");
    }

    private static String label(CloudAssetEntity a) {
        if (a == null) return "?";
        return a.getName() == null ? a.getId().toString() : a.getName();
    }

    private static String tid(UUID tenantId) {
        return tenantId == null ? null : tenantId.toString();
    }

    private record Hop(UUID to, String rel) {}
    private record State(UUID id, List<String> labels, List<String> rels, Set<UUID> seen) {}
}
