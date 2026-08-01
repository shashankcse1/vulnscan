package com.vulnscan.engine.license;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.LicenseGraphEdgeEntity;
import com.vulnscan.core.entity.LicenseGraphNodeEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.LicenseGraphEdgeRepository;
import com.vulnscan.core.repository.LicenseGraphNodeRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.builtin.BuiltinLicenseEngine;
import com.vulnscan.engine.policy.AnalysisPolicyService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Queue;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wave 77 — FOSSA-class license dependency / attribution graph lite.
 */
@Service
public class LicenseGraphService {

    private final LicenseGraphNodeRepository nodeRepository;
    private final LicenseGraphEdgeRepository edgeRepository;
    private final SbomRepository sbomRepository;
    private final FindingRepository findingRepository;
    private final AnalysisPolicyService analysisPolicyService;
    private final BuiltinLicenseEngine licenseEngine;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public LicenseGraphService(LicenseGraphNodeRepository nodeRepository,
                               LicenseGraphEdgeRepository edgeRepository,
                               SbomRepository sbomRepository,
                               FindingRepository findingRepository,
                               AnalysisPolicyService analysisPolicyService,
                               BuiltinLicenseEngine licenseEngine,
                               AuditService auditService) {
        this.nodeRepository = nodeRepository;
        this.edgeRepository = edgeRepository;
        this.sbomRepository = sbomRepository;
        this.findingRepository = findingRepository;
        this.analysisPolicyService = analysisPolicyService;
        this.licenseEngine = licenseEngine;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> graph(UUID tenantId, int limit) {
        int cap = Math.max(1, Math.min(limit, 500));
        List<LicenseGraphNodeEntity> nodes = nodesFor(tenantId);
        List<LicenseGraphEdgeEntity> edges = edgesFor(tenantId);
        List<Map<String, Object>> nodeViews = new ArrayList<>();
        for (LicenseGraphNodeEntity n : nodes) {
            if (nodeViews.size() >= cap) break;
            nodeViews.add(nodeView(n));
        }
        Set<UUID> keep = nodeViews.stream()
                .map(m -> UUID.fromString(String.valueOf(m.get("id"))))
                .collect(Collectors.toSet());
        List<Map<String, Object>> edgeViews = new ArrayList<>();
        for (LicenseGraphEdgeEntity e : edges) {
            if (!keep.contains(e.getFromNodeId()) || !keep.contains(e.getToNodeId())) continue;
            edgeViews.add(edgeView(e));
            if (edgeViews.size() >= cap * 2) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nodeCount", nodes.size());
        out.put("edgeCount", edges.size());
        out.put("packages", nodeRepository.countByNodeType("PACKAGE"));
        out.put("licenses", nodeRepository.countByNodeType("LICENSE"));
        out.put("dependsOn", edgeRepository.countByRelation("depends-on"));
        out.put("attributedTo", edgeRepository.countByRelation("attributed-to"));
        out.put("nodes", nodeViews);
        out.put("edges", edgeViews);
        out.put("cue", "FOSSA-class license attribution graph lite (Wave 77)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> query(UUID tenantId, String license, String packageName,
                                     UUID applicationId, int depth, int limit) {
        int hops = Math.max(0, Math.min(depth, 4));
        int cap = Math.max(1, Math.min(limit, 200));
        List<LicenseGraphNodeEntity> allNodes = nodesFor(tenantId);
        List<LicenseGraphEdgeEntity> allEdges = edgesFor(tenantId);
        Map<UUID, LicenseGraphNodeEntity> byId = new HashMap<>();
        for (LicenseGraphNodeEntity n : allNodes) byId.put(n.getId(), n);

        Set<UUID> seeds = new LinkedHashSet<>();
        for (LicenseGraphNodeEntity n : allNodes) {
            if (applicationId != null && n.getApplicationId() != null
                    && !applicationId.equals(n.getApplicationId())
                    && !"APPLICATION".equals(n.getNodeType())) {
                continue;
            }
            boolean match = false;
            if (license != null && !license.isBlank()) {
                String want = license.trim().toUpperCase(Locale.ROOT);
                if ("LICENSE".equals(n.getNodeType()) && want.equalsIgnoreCase(n.getName())) match = true;
                if (n.getLicenseIdsJson() != null
                        && n.getLicenseIdsJson().toUpperCase(Locale.ROOT).contains(want)) match = true;
            }
            if (packageName != null && !packageName.isBlank()) {
                String pkg = packageName.trim().toLowerCase(Locale.ROOT);
                if (n.getName() != null && n.getName().toLowerCase(Locale.ROOT).contains(pkg)) match = true;
                if (n.getPackageName() != null && n.getPackageName().toLowerCase(Locale.ROOT).contains(pkg)) match = true;
            }
            if ((license == null || license.isBlank()) && (packageName == null || packageName.isBlank())
                    && applicationId != null
                    && ("APPLICATION".equals(n.getNodeType()) && applicationId.equals(n.getApplicationId())
                    || applicationId.equals(n.getApplicationId()))) {
                match = true;
            }
            if (match) seeds.add(n.getId());
        }

        Map<UUID, List<LicenseGraphEdgeEntity>> adj = new HashMap<>();
        for (LicenseGraphEdgeEntity e : allEdges) {
            adj.computeIfAbsent(e.getFromNodeId(), k -> new ArrayList<>()).add(e);
            adj.computeIfAbsent(e.getToNodeId(), k -> new ArrayList<>()).add(e);
        }

        Set<UUID> keep = new LinkedHashSet<>(seeds);
        Queue<UUID> q = new ArrayDeque<>(seeds);
        Map<UUID, Integer> dist = new HashMap<>();
        for (UUID s : seeds) dist.put(s, 0);
        while (!q.isEmpty()) {
            UUID cur = q.poll();
            int d = dist.getOrDefault(cur, 0);
            if (d >= hops) continue;
            for (LicenseGraphEdgeEntity e : adj.getOrDefault(cur, List.of())) {
                UUID other = e.getFromNodeId().equals(cur) ? e.getToNodeId() : e.getFromNodeId();
                if (keep.contains(other)) continue;
                keep.add(other);
                dist.put(other, d + 1);
                q.add(other);
            }
        }

        List<Map<String, Object>> nodes = new ArrayList<>();
        for (UUID id : keep) {
            LicenseGraphNodeEntity n = byId.get(id);
            if (n == null) continue;
            nodes.add(nodeView(n));
            if (nodes.size() >= cap) break;
        }
        Set<UUID> nodeIds = nodes.stream()
                .map(m -> UUID.fromString(String.valueOf(m.get("id"))))
                .collect(Collectors.toSet());
        List<Map<String, Object>> edges = new ArrayList<>();
        for (LicenseGraphEdgeEntity e : allEdges) {
            if (nodeIds.contains(e.getFromNodeId()) && nodeIds.contains(e.getToNodeId())) {
                edges.add(edgeView(e));
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("seedCount", seeds.size());
        out.put("nodeCount", nodes.size());
        out.put("edgeCount", edges.size());
        out.put("depth", hops);
        out.put("license", license);
        out.put("package", packageName);
        out.put("applicationId", applicationId == null ? null : applicationId.toString());
        out.put("nodes", nodes);
        out.put("edges", edges);
        out.put("cue", "License graph query subgraph");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> attribution(UUID tenantId, UUID sbomId, UUID applicationId, int limit) {
        int cap = Math.max(1, Math.min(limit, 500));
        List<Map<String, Object>> rows = new ArrayList<>();
        Map<UUID, LicenseGraphNodeEntity> byId = new HashMap<>();
        for (LicenseGraphNodeEntity n : nodesFor(tenantId)) byId.put(n.getId(), n);

        for (LicenseGraphEdgeEntity e : edgesFor(tenantId)) {
            if (!"attributed-to".equals(e.getRelation())) continue;
            LicenseGraphNodeEntity from = byId.get(e.getFromNodeId());
            LicenseGraphNodeEntity to = byId.get(e.getToNodeId());
            if (from == null || to == null) continue;
            if (sbomId != null) {
                if (from.getSbomId() != null && !sbomId.equals(from.getSbomId())
                        && (e.getSbomId() == null || !sbomId.equals(e.getSbomId()))) continue;
            }
            if (applicationId != null) {
                if (from.getApplicationId() != null && !applicationId.equals(from.getApplicationId())) continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("package", from.getName());
            row.put("version", from.getVersion());
            row.put("purl", from.getPurl());
            row.put("licenseId", to.getName());
            row.put("complianceStatus", to.getComplianceStatus() != null
                    ? to.getComplianceStatus() : from.getComplianceStatus());
            row.put("source", from.getSource());
            row.put("sbomId", from.getSbomId() == null ? null : from.getSbomId().toString());
            row.put("applicationId", from.getApplicationId() == null ? null : from.getApplicationId().toString());
            rows.add(row);
            if (rows.size() >= cap) break;
        }
        rows.sort((a, b) -> String.valueOf(a.get("package")).compareToIgnoreCase(String.valueOf(b.get("package"))));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", rows.size());
        out.put("items", rows);
        out.put("cue", "Package→license attribution notice roll-up (FOSSA-lite)");
        return out;
    }

    @Transactional
    public Map<String, Object> rebuild(UUID tenantId, String actor) {
        clearGraph(tenantId);
        PolicySets policy = policySets(tenantId);
        int packages = 0;
        int licenses = 0;
        int deps = 0;
        int attrs = 0;
        int sbomsParsed = 0;

        for (SbomEntity sbom : sbomRepository.findAll()) {
            if (sbom.getContent() == null || sbom.getContent().isBlank()) continue;
            try {
                JsonNode root = mapper.readTree(sbom.getContent());
                Map<String, UUID> bomRefToNode = new HashMap<>();
                JsonNode components = root.path("components");
                if (components.isArray()) {
                    for (JsonNode c : components) {
                        String name = text(c, "name");
                        if (name == null || name.isBlank()) continue;
                        String version = text(c, "version");
                        String purl = text(c, "purl");
                        String bomRef = text(c, "bom-ref");
                        List<String> lics = extractLicenses(c);
                        LicenseGraphNodeEntity pkg = upsertPackage(tenantId, name, version, purl,
                                lics, sbom.getId(), sbom.getApplicationId(), "SBOM", policy);
                        packages++;
                        if (bomRef != null) bomRefToNode.put(bomRef, pkg.getId());
                        bomRefToNode.put(name + "@" + nullToEmpty(version), pkg.getId());
                        for (String lic : lics) {
                            LicenseGraphNodeEntity licNode = upsertLicense(tenantId, lic, policy);
                            licenses++;
                            if (ensureEdge(tenantId, pkg.getId(), licNode.getId(), "attributed-to", sbom.getId())) {
                                attrs++;
                            }
                        }
                    }
                }
                JsonNode dependencies = root.path("dependencies");
                if (dependencies.isArray()) {
                    for (JsonNode d : dependencies) {
                        String ref = text(d, "ref");
                        UUID from = resolveBomRef(bomRefToNode, ref);
                        if (from == null) continue;
                        JsonNode dependsOn = d.path("dependsOn");
                        if (!dependsOn.isArray()) continue;
                        for (JsonNode dep : dependsOn) {
                            UUID to = resolveBomRef(bomRefToNode, dep.asText(null));
                            if (to == null || to.equals(from)) continue;
                            if (ensureEdge(tenantId, from, to, "depends-on", sbom.getId())) {
                                deps++;
                            }
                        }
                    }
                }
                sbomsParsed++;
            } catch (Exception ignored) {
            }
        }

        for (FindingEntity f : findingRepository.findAll()) {
            if (tenantId != null && f.getTenantId() != null && !tenantId.equals(f.getTenantId())) continue;
            if (f.getCategory() != FindingCategory.LICENSE) continue;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String lic = extractLicenseId(f);
            if (lic == null) continue;
            String pkg = f.getPackageName();
            if (pkg == null || pkg.isBlank()) {
                pkg = f.getLocation() == null ? "unknown" : f.getLocation();
            }
            String version = f.getPackageVersion();
            LicenseGraphNodeEntity pkgNode = upsertPackage(tenantId, pkg, version, null,
                    List.of(lic), null, null, "FINDING", policy);
            packages++;
            LicenseGraphNodeEntity licNode = upsertLicense(tenantId, lic, policy);
            licenses++;
            if (ensureEdge(tenantId, pkgNode.getId(), licNode.getId(), "attributed-to", null)) {
                attrs++;
            }
        }

        auditService.record("LICENSE_GRAPH_REBUILD", actor == null ? "api" : actor,
                "LicenseGraph", "rebuild",
                "sboms=" + sbomsParsed + " packages=" + packages + " attrs=" + attrs, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbomsParsed", sbomsParsed);
        out.put("packagesIndexed", packages);
        out.put("licensesIndexed", licenses);
        out.put("dependsOnEdges", deps);
        out.put("attributionEdges", attrs);
        out.put("nodeCount", nodeRepository.count());
        out.put("edgeCount", edgeRepository.count());
        out.put("cue", "Rebuilt license graph from SBOMs + LICENSE findings");
        return out;
    }

    @Transactional
    public Map<String, Object> seed(UUID tenantId, Map<String, Object> body) {
        PolicySets policy = policySets(tenantId);
        List<Map<String, Object>> seeded = new ArrayList<>();
        Object packages = body == null ? null : body.get("packages");
        if (packages instanceof List<?> list && !list.isEmpty()) {
            for (Object item : list) {
                if (!(item instanceof Map<?, ?> m)) continue;
                String name = str(m.get("package"), str(m.get("name"), "pkg"));
                String version = str(m.get("version"), "0");
                String lic = str(m.get("license"), str(m.get("licenseId"), "MIT")).toUpperCase(Locale.ROOT);
                String dependsOn = str(m.get("dependsOn"), null);
                LicenseGraphNodeEntity pkg = upsertPackage(tenantId, name, version, null,
                        List.of(lic), null, null, "SEED", policy);
                LicenseGraphNodeEntity licNode = upsertLicense(tenantId, lic, policy);
                ensureEdge(tenantId, pkg.getId(), licNode.getId(), "attributed-to", null);
                if (dependsOn != null) {
                    LicenseGraphNodeEntity dep = upsertPackage(tenantId, dependsOn, "0", null,
                            List.of(), null, null, "SEED", policy);
                    ensureEdge(tenantId, pkg.getId(), dep.getId(), "depends-on", null);
                }
                seeded.add(nodeView(pkg));
            }
        } else {
            // lab defaults: root app → lodash(MIT) → left-pad(GPL) + mongo(SSPL)
            LicenseGraphNodeEntity root = upsertPackage(tenantId, "demo-app", "1.0.0",
                    "pkg:generic/demo-app@1.0.0", List.of("MIT"), null, null, "SEED", policy);
            ensureEdge(tenantId, root.getId(), upsertLicense(tenantId, "MIT", policy).getId(),
                    "attributed-to", null);
            LicenseGraphNodeEntity lodash = upsertPackage(tenantId, "lodash", "4.17.20",
                    "pkg:npm/lodash@4.17.20", List.of("MIT"), null, null, "SEED", policy);
            ensureEdge(tenantId, lodash.getId(), upsertLicense(tenantId, "MIT", policy).getId(),
                    "attributed-to", null);
            ensureEdge(tenantId, root.getId(), lodash.getId(), "depends-on", null);
            LicenseGraphNodeEntity leftPad = upsertPackage(tenantId, "left-pad", "1.3.0",
                    "pkg:npm/left-pad@1.3.0", List.of("GPL-3.0"), null, null, "SEED", policy);
            ensureEdge(tenantId, leftPad.getId(), upsertLicense(tenantId, "GPL-3.0", policy).getId(),
                    "attributed-to", null);
            ensureEdge(tenantId, lodash.getId(), leftPad.getId(), "depends-on", null);
            LicenseGraphNodeEntity mongo = upsertPackage(tenantId, "mongo-driver", "3.6.0",
                    "pkg:npm/mongo-driver@3.6.0", List.of("SSPL-1.0"), null, null, "SEED", policy);
            ensureEdge(tenantId, mongo.getId(), upsertLicense(tenantId, "SSPL-1.0", policy).getId(),
                    "attributed-to", null);
            ensureEdge(tenantId, root.getId(), mongo.getId(), "depends-on", null);
            seeded.add(nodeView(root));
            seeded.add(nodeView(lodash));
            seeded.add(nodeView(leftPad));
            seeded.add(nodeView(mongo));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("seeded", seeded.size());
        out.put("nodeCount", nodeRepository.count());
        out.put("edgeCount", edgeRepository.count());
        out.put("items", seeded);
        out.put("cue", "Offline license graph seed for air-gap / lab (Wave 77)");
        return out;
    }

    @Transactional(readOnly = true)
    public String exportCsv(UUID tenantId, int limit) {
        Map<String, Object> attr = attribution(tenantId, null, null, limit);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) attr.getOrDefault("items", List.of());
        StringBuilder sb = new StringBuilder();
        sb.append("package,version,licenseId,complianceStatus,source,purl\n");
        for (Map<String, Object> row : items) {
            sb.append(csv(String.valueOf(row.get("package")))).append(',')
                    .append(csv(String.valueOf(row.getOrDefault("version", "")))).append(',')
                    .append(csv(String.valueOf(row.get("licenseId")))).append(',')
                    .append(csv(String.valueOf(row.getOrDefault("complianceStatus", "")))).append(',')
                    .append(csv(String.valueOf(row.getOrDefault("source", "")))).append(',')
                    .append(csv(String.valueOf(row.getOrDefault("purl", ""))))
                    .append('\n');
        }
        auditService.record("LICENSE_GRAPH_EXPORT", "api", "LicenseGraph", "csv",
                "rows=" + items.size(), tenantId);
        return sb.toString();
    }

    private void clearGraph(UUID tenantId) {
        if (tenantId == null) {
            edgeRepository.deleteAll();
            nodeRepository.deleteAll();
        } else {
            edgeRepository.deleteByTenantId(tenantId);
            nodeRepository.deleteByTenantId(tenantId);
            // also clear null-tenant lab rows when operating as default tenant
            for (LicenseGraphEdgeEntity e : edgeRepository.findAll()) {
                if (e.getTenantId() == null) edgeRepository.delete(e);
            }
            for (LicenseGraphNodeEntity n : nodeRepository.findAll()) {
                if (n.getTenantId() == null) nodeRepository.delete(n);
            }
        }
    }

    private LicenseGraphNodeEntity upsertPackage(UUID tenantId, String name, String version, String purl,
                                                 List<String> licenses, UUID sbomId, UUID applicationId,
                                                 String source, PolicySets policy) {
        String key = "pkg|" + name.toLowerCase(Locale.ROOT) + "|" + nullToEmpty(version).toLowerCase(Locale.ROOT);
        LicenseGraphNodeEntity n = findNode(tenantId, key).orElseGet(LicenseGraphNodeEntity::new);
        if (n.getId() == null) {
            n.setId(UUID.randomUUID());
            n.setCreatedAt(Instant.now());
            n.setNodeKey(key);
            n.setNodeType("PACKAGE");
        }
        n.setTenantId(tenantId);
        n.setName(name);
        n.setVersion(version);
        n.setPurl(purl);
        n.setPackageName(name);
        n.setSbomId(sbomId);
        n.setApplicationId(applicationId);
        n.setSource(source);
        n.setLicenseIdsJson(toJsonArray(licenses));
        String worst = "ALLOWED";
        for (String lic : licenses) {
            String st = classify(lic, policy);
            if (statusRank(st) > statusRank(worst)) worst = st;
        }
        if (licenses.isEmpty()) worst = "UNKNOWN";
        n.setComplianceStatus(worst);
        n.setUpdatedAt(Instant.now());
        return nodeRepository.save(n);
    }

    private LicenseGraphNodeEntity upsertLicense(UUID tenantId, String licenseId, PolicySets policy) {
        String lic = licenseId.toUpperCase(Locale.ROOT);
        String key = "lic|" + lic.toLowerCase(Locale.ROOT);
        LicenseGraphNodeEntity n = findNode(tenantId, key).orElseGet(LicenseGraphNodeEntity::new);
        if (n.getId() == null) {
            n.setId(UUID.randomUUID());
            n.setCreatedAt(Instant.now());
            n.setNodeKey(key);
            n.setNodeType("LICENSE");
        }
        n.setTenantId(tenantId);
        n.setName(lic);
        n.setLicenseIdsJson("[\"" + lic + "\"]");
        n.setComplianceStatus(classify(lic, policy));
        n.setSource("POLICY");
        n.setUpdatedAt(Instant.now());
        return nodeRepository.save(n);
    }

    private boolean ensureEdge(UUID tenantId, UUID from, UUID to, String relation, UUID sbomId) {
        Optional<LicenseGraphEdgeEntity> existing =
                edgeRepository.findByTenantIdAndFromNodeIdAndToNodeIdAndRelation(tenantId, from, to, relation);
        if (existing.isPresent()) return false;
        // also check null-tenant uniqueness for lab
        for (LicenseGraphEdgeEntity e : edgeRepository.findByFromNodeId(from)) {
            if (to.equals(e.getToNodeId()) && relation.equals(e.getRelation())
                    && (tenantId == null ? e.getTenantId() == null : tenantId.equals(e.getTenantId()))) {
                return false;
            }
        }
        LicenseGraphEdgeEntity e = new LicenseGraphEdgeEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setFromNodeId(from);
        e.setToNodeId(to);
        e.setRelation(relation);
        e.setSbomId(sbomId);
        e.setCreatedAt(Instant.now());
        edgeRepository.save(e);
        return true;
    }

    private Optional<LicenseGraphNodeEntity> findNode(UUID tenantId, String key) {
        if (tenantId != null) {
            Optional<LicenseGraphNodeEntity> t = nodeRepository.findByTenantIdAndNodeKey(tenantId, key);
            if (t.isPresent()) return t;
        }
        return nodeRepository.findByNodeKey(key);
    }

    private List<LicenseGraphNodeEntity> nodesFor(UUID tenantId) {
        if (tenantId == null) return nodeRepository.findAllByOrderByUpdatedAtDesc();
        List<LicenseGraphNodeEntity> t = nodeRepository.findByTenantIdOrderByUpdatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return nodeRepository.findAllByOrderByUpdatedAtDesc();
    }

    private List<LicenseGraphEdgeEntity> edgesFor(UUID tenantId) {
        if (tenantId == null) return edgeRepository.findAll();
        List<LicenseGraphEdgeEntity> t = edgeRepository.findByTenantId(tenantId);
        if (!t.isEmpty()) return t;
        return edgeRepository.findAll();
    }

    private Map<String, Object> nodeView(LicenseGraphNodeEntity n) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", n.getId().toString());
        m.put("nodeKey", n.getNodeKey());
        m.put("type", n.getNodeType());
        m.put("name", n.getName());
        m.put("version", n.getVersion());
        m.put("purl", n.getPurl());
        m.put("complianceStatus", n.getComplianceStatus());
        m.put("source", n.getSource());
        m.put("sbomId", n.getSbomId() == null ? null : n.getSbomId().toString());
        m.put("applicationId", n.getApplicationId() == null ? null : n.getApplicationId().toString());
        try {
            m.put("licenses", n.getLicenseIdsJson() == null || n.getLicenseIdsJson().isBlank()
                    ? List.of() : mapper.readValue(n.getLicenseIdsJson(), List.class));
        } catch (Exception ex) {
            m.put("licenses", List.of());
        }
        return m;
    }

    private Map<String, Object> edgeView(LicenseGraphEdgeEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("from", e.getFromNodeId().toString());
        m.put("to", e.getToNodeId().toString());
        m.put("relation", e.getRelation());
        m.put("sbomId", e.getSbomId() == null ? null : e.getSbomId().toString());
        return m;
    }

    private List<String> extractLicenses(JsonNode c) {
        Set<String> out = new LinkedHashSet<>();
        JsonNode licenses = c.path("licenses");
        if (licenses.isArray()) {
            for (JsonNode l : licenses) {
                String id = text(l.path("license"), "id");
                if (id == null) id = text(l.path("license"), "name");
                if (id == null) id = text(l, "expression");
                if (id != null && !id.isBlank()) out.add(id.toUpperCase(Locale.ROOT));
            }
        }
        String expression = text(c, "license");
        if (expression != null) out.add(expression.toUpperCase(Locale.ROOT));
        return new ArrayList<>(out);
    }

    private static UUID resolveBomRef(Map<String, UUID> map, String ref) {
        if (ref == null || ref.isBlank()) return null;
        UUID direct = map.get(ref);
        if (direct != null) return direct;
        // try name@version
        return map.get(ref);
    }

    private PolicySets policySets(UUID tenantId) {
        Map<String, Object> policy = analysisPolicyService.get(tenantId);
        Set<String> forbidden = parseCsv(policy.get("forbiddenLicenses"));
        Set<String> allowed = parseCsv(policy.get("allowedLicenses"));
        forbidden.addAll(licenseEngine.denySet());
        return new PolicySets(forbidden, allowed);
    }

    private static String classify(String id, PolicySets policy) {
        String lic = id == null ? "" : id.toUpperCase(Locale.ROOT);
        if (policy.forbidden.contains(lic)) return "DENIED";
        if (!policy.allowed.isEmpty() && !policy.allowed.contains(lic)) return "REVIEW";
        if (policy.allowed.contains(lic)) return "ALLOWED";
        return "UNKNOWN";
    }

    private static int statusRank(String s) {
        return switch (s == null ? "" : s.toUpperCase(Locale.ROOT)) {
            case "DENIED" -> 4;
            case "REVIEW" -> 3;
            case "UNKNOWN" -> 2;
            case "ALLOWED" -> 1;
            default -> 0;
        };
    }

    private static Set<String> parseCsv(Object raw) {
        Set<String> out = new LinkedHashSet<>();
        if (raw == null) return out;
        String s = String.valueOf(raw).trim();
        if (s.isBlank() || "null".equalsIgnoreCase(s)) return out;
        return Arrays.stream(s.split("[,\\s]+"))
                .map(String::trim)
                .filter(x -> !x.isEmpty())
                .map(x -> x.toUpperCase(Locale.ROOT))
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    private static String extractLicenseId(FindingEntity f) {
        String fingerprint = f.getFingerprint();
        if (fingerprint != null && fingerprint.startsWith("license|")) {
            String[] p = fingerprint.split("\\|");
            if (p.length >= 2) return p[1].toUpperCase(Locale.ROOT);
        }
        String title = f.getTitle();
        if (title != null && title.toLowerCase(Locale.ROOT).contains("denied license detected:")) {
            return title.substring(title.indexOf(':') + 1).trim().toUpperCase(Locale.ROOT);
        }
        if (f.getSubCategory() != null && !f.getSubCategory().isBlank()) {
            return f.getSubCategory().trim().toUpperCase(Locale.ROOT);
        }
        return null;
    }

    private String toJsonArray(List<String> licenses) {
        try {
            return mapper.writeValueAsString(licenses == null ? List.of() : licenses);
        } catch (Exception e) {
            return "[]";
        }
    }

    private static String text(JsonNode n, String field) {
        if (n == null || n.isMissingNode()) return null;
        JsonNode v = n.path(field);
        if (v.isMissingNode() || v.isNull()) return null;
        String s = v.asText(null);
        return s == null || s.isBlank() ? null : s;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String str(Object o, String def) {
        if (o == null) return def;
        String s = String.valueOf(o).trim();
        return s.isEmpty() || "null".equals(s) ? def : s;
    }

    private static String csv(String s) {
        if (s == null || "null".equals(s)) return "";
        String v = s.replace("\"", "\"\"");
        if (v.contains(",") || v.contains("\"") || v.contains("\n")) return "\"" + v + "\"";
        return v;
    }

    private record PolicySets(Set<String> forbidden, Set<String> allowed) {}
}
