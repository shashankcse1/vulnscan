package com.vulnscan.engine.supplychain;

import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.sbom.CycloneDxGenerator;
import com.vulnscan.engine.vex.OpenVexCatalogSyncService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 364 — GUAC collector adapter lite.
 * Builds in-memory SBOM→package→VEX/Scorecard edges — not GUAC Neo4j / not Cypher required.
 */
@Service
public class GuacCollectorLiteService {

    public static final String CUE =
            "GUAC collector lite — in-memory SBOM/VEX/Scorecard edges; not GUAC Neo4j / not Cypher required";

    private final SbomRepository sbomRepository;
    private final CycloneDxGenerator cycloneDxGenerator;
    private final ObjectProvider<OpenVexCatalogSyncService> openVexProvider;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> nodes = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Map<String, Object>> edges = new ConcurrentHashMap<>();

    public GuacCollectorLiteService(SbomRepository sbomRepository,
                                    CycloneDxGenerator cycloneDxGenerator,
                                    ObjectProvider<OpenVexCatalogSyncService> openVexProvider,
                                    AuditService auditService) {
        this.sbomRepository = sbomRepository;
        this.cycloneDxGenerator = cycloneDxGenerator;
        this.openVexProvider = openVexProvider;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> collect(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = intOr(body, "limit", 50);

        List<Map<String, Object>> newNodes = new ArrayList<>();
        List<Map<String, Object>> newEdges = new ArrayList<>();

        int sboms = 0;
        for (SbomEntity s : sbomRepository.findAll()) {
            if (sboms >= 25) break;
            sboms++;
            String sbomNode = "sbom:" + s.getId();
            putNode(sbomNode, "SBOM", s.getTarget(), Map.of("format", s.getFormat()), newNodes, dryRun);
            try {
                Map<String, String> comps = cycloneDxGenerator.extractComponents(s.getContent());
                int n = 0;
                for (Map.Entry<String, String> e : comps.entrySet()) {
                    if (n++ >= limit) break;
                    String pkg = "pkg:" + e.getKey() + "@" + (e.getValue() == null ? "" : e.getValue());
                    putNode(pkg, "PACKAGE", e.getKey(), Map.of("version", e.getValue()), newNodes, dryRun);
                    putEdge(sbomNode + "->" + pkg, sbomNode, pkg, "CONTAINS", newEdges, dryRun);
                }
            } catch (Exception ignored) {
            }
        }

        OpenVexCatalogSyncService vex = openVexProvider.getIfAvailable();
        if (vex != null) {
            if (forceSeed) {
                vex.syncDocuments(Map.of("forceSeed", true, "dryRun", dryRun), tenantId, actor);
                vex.syncStatements(Map.of("forceSeed", true, "dryRun", dryRun), tenantId, actor);
            }
            Map<String, Object> summary = vex.summary(tenantId);
            String vexNode = "vex:catalog";
            putNode(vexNode, "VEX", "OpenVEX catalog", Map.of(
                    "statements", summary.get("statements"),
                    "documents", summary.get("documents")), newNodes, dryRun);
            putEdge("portfolio->vex", "portfolio:default", vexNode, "HAS_VEX", newEdges, dryRun);
            putNode("portfolio:default", "PORTFOLIO", "default", Map.of(), newNodes, dryRun);
        }

        if (forceSeed) {
            String sc = "scorecard:seed";
            putNode(sc, "SCORECARD", "openssf-scorecard-seed", Map.of("score", 7.2), newNodes, dryRun);
            putEdge("portfolio->scorecard", "portfolio:default", sc, "HAS_SCORECARD", newEdges, dryRun);
            putNode("portfolio:default", "PORTFOLIO", "default", Map.of(), newNodes, dryRun);
        }

        if (!dryRun) {
            auditService.record("GUAC_COLLECT", actor, "GuacLite", "graph",
                    "nodes=" + nodes.size() + " edges=" + edges.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("nodesCollected", newNodes.size());
        out.put("edgesCollected", newEdges.size());
        out.put("graphNodes", dryRun ? newNodes.size() : nodes.size());
        out.put("graphEdges", dryRun ? newEdges.size() : edges.size());
        out.put("sampleNodes", (dryRun ? newNodes : new ArrayList<>(nodes.values())).stream().limit(10).toList());
        out.put("sampleEdges", (dryRun ? newEdges : new ArrayList<>(edges.values())).stream().limit(10).toList());
        out.put("wave", 364);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art20"));
        return out;
    }

    public Map<String, Object> query(Map<String, Object> body, UUID tenantId) {
        String type = body == null || body.get("nodeType") == null ? null
                : String.valueOf(body.get("nodeType")).trim().toUpperCase(Locale.ROOT);
        String q = body == null || body.get("q") == null ? null
                : String.valueOf(body.get("q")).trim().toLowerCase(Locale.ROOT);
        int limit = intOr(body, "limit", 50);
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> n : nodes.values()) {
            if (type != null && !type.equalsIgnoreCase(String.valueOf(n.get("type")))) continue;
            if (q != null && !String.valueOf(n.get("label")).toLowerCase(Locale.ROOT).contains(q)
                    && !String.valueOf(n.get("id")).toLowerCase(Locale.ROOT).contains(q)) continue;
            items.add(n);
            if (items.size() >= limit) break;
        }
        List<Map<String, Object>> edgeItems = new ArrayList<>(edges.values());
        if (edgeItems.size() > limit) edgeItems = edgeItems.subList(0, limit);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nodeCount", nodes.size());
        out.put("edgeCount", edges.size());
        out.put("nodes", items);
        out.put("edges", edgeItems);
        out.put("wave", 364);
        out.put("cue", CUE);
        return out;
    }

    /**
     * Wave 375 — GUAC blast-radius query deepen.
     * BFS from seed node across in-memory edges — not Neo4j Cypher / not Wiz blast SaaS.
     */
    public Map<String, Object> blastRadius(Map<String, Object> body, UUID tenantId, String actor) {
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        if ((nodes.isEmpty() || edges.isEmpty()) && forceSeed) {
            collect(Map.of("dryRun", false, "forceSeed", true, "limit", 50), tenantId, actor);
        }
        String seed = body == null || body.get("seed") == null ? null
                : String.valueOf(body.get("seed")).trim();
        if (seed == null || seed.isBlank()) {
            seed = nodes.keySet().stream().findFirst().orElse("portfolio:default");
        }
        int maxHops = Math.max(1, Math.min(6, intOr(body, "maxHops", 3)));
        int limit = intOr(body, "limit", 100);

        Map<String, List<Map<String, Object>>> adj = new LinkedHashMap<>();
        for (Map<String, Object> e : edges.values()) {
            String from = String.valueOf(e.get("from"));
            String to = String.valueOf(e.get("to"));
            adj.computeIfAbsent(from, k -> new ArrayList<>()).add(e);
            // undirected for blast lite
            Map<String, Object> rev = new LinkedHashMap<>(e);
            rev.put("from", to);
            rev.put("to", from);
            adj.computeIfAbsent(to, k -> new ArrayList<>()).add(rev);
        }

        List<Map<String, Object>> reached = new ArrayList<>();
        List<Map<String, Object>> pathEdges = new ArrayList<>();
        java.util.ArrayDeque<String> q = new java.util.ArrayDeque<>();
        java.util.Map<String, Integer> dist = new LinkedHashMap<>();
        q.add(seed);
        dist.put(seed, 0);
        if (nodes.containsKey(seed)) {
            Map<String, Object> n0 = new LinkedHashMap<>(nodes.get(seed));
            n0.put("hop", 0);
            reached.add(n0);
        } else {
            Map<String, Object> phantom = new LinkedHashMap<>();
            phantom.put("id", seed);
            phantom.put("type", "SEED");
            phantom.put("label", seed);
            phantom.put("hop", 0);
            reached.add(phantom);
        }

        while (!q.isEmpty() && reached.size() < limit) {
            String cur = q.poll();
            int d = dist.getOrDefault(cur, 0);
            if (d >= maxHops) continue;
            for (Map<String, Object> e : adj.getOrDefault(cur, List.of())) {
                String next = String.valueOf(e.get("to"));
                if (dist.containsKey(next)) continue;
                dist.put(next, d + 1);
                q.add(next);
                Map<String, Object> n = nodes.containsKey(next)
                        ? new LinkedHashMap<>(nodes.get(next))
                        : new LinkedHashMap<>(Map.of("id", next, "type", "UNKNOWN", "label", next));
                n.put("hop", d + 1);
                reached.add(n);
                Map<String, Object> pe = new LinkedHashMap<>(e);
                pe.put("hop", d + 1);
                pathEdges.add(pe);
                if (reached.size() >= limit) break;
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("seed", seed);
        out.put("maxHops", maxHops);
        out.put("reachedCount", reached.size());
        out.put("edgeCount", pathEdges.size());
        out.put("nodes", reached);
        out.put("edges", pathEdges);
        out.put("wave", 375);
        out.put("cue", "GUAC blast-radius lite — BFS hops on in-memory graph; not Neo4j / not Wiz blast SaaS");
        out.put("euArticleTags", List.of("CRA-Art20"));
        return out;
    }

    private void putNode(String id, String type, String label, Map<String, Object> attrs,
                         List<Map<String, Object>> buf, boolean dryRun) {
        Map<String, Object> n = new LinkedHashMap<>();
        n.put("id", id);
        n.put("type", type);
        n.put("label", label);
        n.put("attrs", attrs);
        n.put("updatedAt", Instant.now().toString());
        buf.add(n);
        if (!dryRun) nodes.put(id, n);
    }

    private void putEdge(String id, String from, String to, String rel,
                         List<Map<String, Object>> buf, boolean dryRun) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("id", id);
        e.put("from", from);
        e.put("to", to);
        e.put("rel", rel);
        buf.add(e);
        if (!dryRun) edges.put(id, e);
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Integer.parseInt(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }
}
