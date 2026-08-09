package com.vulnscan.engine.cnapp;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 373 — Attack-path canvas API MVP.
 * Nodes/edges/hopDetails envelope from AttackPathRankerService — not Neo4j product / not Wiz canvas SaaS.
 */
@Service
public class AttackPathCanvasService {

    public static final String CUE =
            "Attack-path canvas lite — nodes/edges from ranked paths; not Neo4j / not Wiz canvas SaaS";

    private final AttackPathRankerService rankerService;
    private final AuditService auditService;

    public AttackPathCanvasService(AttackPathRankerService rankerService, AuditService auditService) {
        this.rankerService = rankerService;
        this.auditService = auditService;
    }

    public Map<String, Object> canvas(Map<String, Object> body, UUID tenantId, String actor) {
        int limit = 10;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(30, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }
        boolean includeCspm = body != null
                && Boolean.parseBoolean(String.valueOf(body.getOrDefault("includeCspm", "false")));
        Map<String, Object> ranked = rankerService.rankedPaths(limit, tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> paths = ranked.get("paths") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();

        Map<String, Map<String, Object>> nodes = new LinkedHashMap<>();
        List<Map<String, Object>> edges = new ArrayList<>();
        List<Map<String, Object>> pathViews = new ArrayList<>();
        int edgeSeq = 0;

        nodes.put("internet", node("internet", "INTERNET", "internet", Map.of("public", true)));

        for (Map<String, Object> path : paths) {
            List<String> nodeIds = new ArrayList<>();
            String prev = null;
            Object hd = path.get("hopDetails");
            if (hd instanceof List<?> hops && !hops.isEmpty()) {
                for (Object o : hops) {
                    if (!(o instanceof Map<?, ?> hop)) continue;
                    String kind = String.valueOf(hop.get("kind"));
                    if ("edge".equals(kind)) {
                        // relation recorded on next edge emit
                        continue;
                    }
                    String label = hop.get("label") == null ? "?" : String.valueOf(hop.get("label"));
                    String id;
                    if ("entry".equals(kind) || "internet".equalsIgnoreCase(label)) {
                        id = "internet";
                    } else if (hop.get("assetId") != null) {
                        id = "asset:" + hop.get("assetId");
                    } else {
                        id = "n:" + label.toLowerCase().replaceAll("[^a-z0-9._-]+", "-");
                    }
                    String type = hop.get("type") != null ? String.valueOf(hop.get("type"))
                            : ("internet".equals(id) ? "INTERNET" : "ASSET");
                    Map<String, Object> attrs = new LinkedHashMap<>();
                    if (hop.get("public") != null) attrs.put("public", hop.get("public"));
                    if (hop.get("signals") != null) attrs.put("signals", hop.get("signals"));
                    if (hop.get("provider") != null) attrs.put("provider", hop.get("provider"));
                    nodes.putIfAbsent(id, node(id, type, label, attrs));
                    nodeIds.add(id);
                    if (prev != null) {
                        Map<String, Object> e = new LinkedHashMap<>();
                        e.put("id", "e" + (++edgeSeq));
                        e.put("from", prev);
                        e.put("to", id);
                        e.put("rel", "PATH");
                        e.put("pathScore", path.get("score"));
                        edges.add(e);
                    }
                    prev = id;
                }
            } else {
                @SuppressWarnings("unchecked")
                List<String> rawPath = path.get("path") instanceof List<?> pl
                        ? pl.stream().map(String::valueOf).toList() : List.of();
                for (int i = 0; i < rawPath.size(); i += 2) {
                    String label = rawPath.get(i);
                    String id = "internet".equalsIgnoreCase(label) ? "internet"
                            : "n:" + label.toLowerCase().replaceAll("[^a-z0-9._-]+", "-");
                    nodes.putIfAbsent(id, node(id, i == 0 ? "INTERNET" : "ASSET", label, Map.of()));
                    nodeIds.add(id);
                    if (prev != null) {
                        Map<String, Object> e = new LinkedHashMap<>();
                        e.put("id", "e" + (++edgeSeq));
                        e.put("from", prev);
                        e.put("to", id);
                        e.put("rel", i > 0 && i - 1 < rawPath.size() ? "PATH" : "PATH");
                        e.put("pathScore", path.get("score"));
                        edges.add(e);
                    }
                    prev = id;
                }
            }

            Map<String, Object> pv = new LinkedHashMap<>();
            pv.put("score", path.get("score"));
            pv.put("path", path.get("path"));
            pv.put("nodeIds", nodeIds);
            pv.put("reasons", path.get("rationale") != null ? path.get("rationale") : path.get("signals"));
            pv.put("findingRefs", path.get("findingRefs"));
            pv.put("hopDetails", path.get("hopDetails"));
            pathViews.add(pv);
        }

        if (paths.isEmpty()) {
            nodes.put("n:api", node("n:api", "COMPUTE", "public-api", Map.of("public", true)));
            nodes.put("n:db", node("n:db", "DATA", "customer-db", Map.of()));
            edges.add(edge("e1", "internet", "n:api", "EXPOSES"));
            edges.add(edge("e2", "n:api", "n:db", "READS"));
            pathViews.add(Map.of(
                    "score", 72,
                    "path", List.of("internet", "public-api", "customer-db"),
                    "nodeIds", List.of("internet", "n:api", "n:db"),
                    "reasons", List.of("seed canvas — enrich inventory for live paths"),
                    "findingRefs", List.of()));
        }

        if (includeCspm) {
            // Wave 389 — CSPM join cues on public/compute nodes (not live CSPM SaaS)
            for (Map<String, Object> n : nodes.values()) {
                String type = String.valueOf(n.getOrDefault("type", ""));
                @SuppressWarnings("unchecked")
                Map<String, Object> attrs = n.get("attrs") instanceof Map<?, ?> a
                        ? new LinkedHashMap<>((Map<String, Object>) a) : new LinkedHashMap<>();
                if ("INTERNET".equalsIgnoreCase(type) || Boolean.TRUE.equals(attrs.get("public"))
                        || "COMPUTE".equalsIgnoreCase(type)) {
                    attrs.put("cspmHints", List.of("public-exposure", "review-prowler-sg", "nis2-art21-network"));
                    n.put("attrs", attrs);
                }
            }
        }

        auditService.record("ATTACK_PATH_CANVAS", actor, "AttackPathCanvas", "canvas",
                "paths=" + pathViews.size() + " nodes=" + nodes.size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nodes", new ArrayList<>(nodes.values()));
        out.put("edges", edges);
        out.put("paths", pathViews);
        out.put("pathCount", pathViews.size());
        out.put("nodeCount", nodes.size());
        out.put("edgeCount", edges.size());
        out.put("includeCspm", includeCspm);
        out.put("wave", includeCspm ? 389 : 373);
        out.put("cue", includeCspm
                ? "Attack-path canvas + CSPM join lite — not Neo4j / not Wiz canvas SaaS"
                : CUE);
        return out;
    }

    /** Wave 389 — export canvas as JSON or Graphviz DOT cue. */
    public Map<String, Object> export(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> canvas = canvas(body == null ? Map.of("includeCspm", true) : body, tenantId, actor);
        String format = body != null && body.get("format") != null
                ? String.valueOf(body.get("format")).trim().toLowerCase() : "json";
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", format);
        out.put("canvas", canvas);
        if ("graphviz".equals(format) || "dot".equals(format)) {
            StringBuilder dot = new StringBuilder("digraph AttackPath {\n");
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> ns = canvas.get("nodes") instanceof List<?> l
                    ? (List<Map<String, Object>>) l : List.of();
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> es = canvas.get("edges") instanceof List<?> l
                    ? (List<Map<String, Object>>) l : List.of();
            for (Map<String, Object> n : ns) {
                String id = String.valueOf(n.get("id")).replace("\"", "");
                String label = String.valueOf(n.get("label")).replace("\"", "");
                dot.append("  \"").append(id).append("\" [label=\"").append(label).append("\"];\n");
            }
            for (Map<String, Object> e : es) {
                dot.append("  \"").append(e.get("from")).append("\" -> \"")
                        .append(e.get("to")).append("\" [label=\"")
                        .append(e.getOrDefault("rel", "PATH")).append("\"];\n");
            }
            dot.append("}\n");
            out.put("dot", dot.toString());
        }
        out.put("wave", 389);
        out.put("cue", "Attack-path CSPM export lite — Graphviz/JSON cue; not Neo4j / not Wiz export SaaS");
        return out;
    }

    private static Map<String, Object> node(String id, String type, String label, Map<String, Object> attrs) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("type", type);
        m.put("label", label);
        m.put("attrs", attrs);
        return m;
    }

    private static Map<String, Object> edge(String id, String from, String to, String rel) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("id", id);
        e.put("from", from);
        e.put("to", to);
        e.put("rel", rel);
        return e;
    }
}
