package com.vulnscan.engine.correlate;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Builds CNAPP-style attack paths from correlated findings (entry → privilege → impact).
 * Not a full cloud asset inventory graph — a risk-path model over scan findings.
 */
@Component
public class AttackPathGraph {

    public record Node(String id, String label, String kind, String severity) {}
    public record Edge(String from, String to, String relation) {}
    public record Path(String id, String title, Severity severity, List<String> nodeIds, String rationale) {}
    public record Graph(List<Node> nodes, List<Edge> edges, List<Path> paths, int pathCount) {}

    public Graph build(List<FindingDraft> findings) {
        Map<String, Node> nodes = new LinkedHashMap<>();
        List<Edge> edges = new ArrayList<>();
        List<Path> paths = new ArrayList<>();

        List<FindingDraft> entry = findings.stream().filter(this::isEntry).toList();
        List<FindingDraft> privilege = findings.stream().filter(this::isPrivilege).toList();
        List<FindingDraft> impact = findings.stream().filter(this::isImpact).toList();
        List<FindingDraft> blind = findings.stream().filter(this::isBlindSpot).toList();

        for (FindingDraft f : entry) addNode(nodes, f, "ENTRY");
        for (FindingDraft f : privilege) addNode(nodes, f, "PRIVILEGE");
        for (FindingDraft f : impact) addNode(nodes, f, "IMPACT");
        for (FindingDraft f : blind) addNode(nodes, f, "BLIND_SPOT");

        int pathIdx = 0;
        for (FindingDraft e : entry) {
            String eId = nodeId(e);
            for (FindingDraft p : privilege) {
                String pId = nodeId(p);
                edges.add(new Edge(eId, pId, "enables"));
                for (FindingDraft i : impact) {
                    String iId = nodeId(i);
                    edges.add(new Edge(pId, iId, "reaches"));
                    List<String> chain = new ArrayList<>(List.of(eId, pId, iId));
                    String rationale = "Internet/edge entry via " + shortLabel(e)
                            + " enables privilege via " + shortLabel(p)
                            + " to impact " + shortLabel(i);
                    if (!blind.isEmpty()) {
                        FindingDraft b = blind.get(0);
                        String bId = nodeId(b);
                        edges.add(new Edge(iId, bId, "undetected-by"));
                        chain.add(bId);
                        rationale += "; runtime blind spot: " + shortLabel(b);
                    }
                    Severity sev = worst(e.getSeverity(), p.getSeverity(), i.getSeverity());
                    paths.add(new Path("path-" + (++pathIdx), "Attack path: " + shortLabel(e) + " → " + shortLabel(i),
                            sev, chain, rationale));
                }
            }
            // Entry directly to impact (e.g. public + critical CVE without separate privilege node)
            if (privilege.isEmpty()) {
                for (FindingDraft i : impact) {
                    String iId = nodeId(i);
                    edges.add(new Edge(eId, iId, "exposes"));
                    List<String> chain = new ArrayList<>(List.of(eId, iId));
                    if (!blind.isEmpty()) {
                        String bId = nodeId(blind.get(0));
                        edges.add(new Edge(iId, bId, "undetected-by"));
                        chain.add(bId);
                    }
                    paths.add(new Path("path-" + (++pathIdx),
                            "Attack path: " + shortLabel(e) + " → " + shortLabel(i),
                            worst(e.getSeverity(), i.getSeverity()),
                            chain,
                            "Exposed surface reaches high-impact finding without compensating control."));
                }
            }
        }

        // Cap noise
        if (paths.size() > 25) {
            paths = paths.subList(0, 25);
        }
        return new Graph(new ArrayList<>(nodes.values()), dedupeEdges(edges), paths, paths.size());
    }

    /** Emit findings summarizing top paths for persistence in the scan. */
    public List<FindingDraft> toFindings(Graph graph) {
        List<FindingDraft> out = new ArrayList<>();
        int n = 0;
        for (Path p : graph.paths()) {
            if (n++ >= 10) break;
            out.add(new FindingDraft()
                    .setTitle(p.title())
                    .setDescription(p.rationale() + " Nodes: " + String.join(" → ", p.nodeIds()))
                    .setSeverity(p.severity())
                    .setCategory(FindingCategory.CORRELATION)
                    .setSubCategory("ATTACK_PATH")
                    .setExposure(Exposure.PUBLIC)
                    .setComplianceTags("CNAPP|ATTACK_PATH")
                    .setRemediation("Break the path: remove public entry, fix privilege weakness, or restore runtime detection.")
                    .setEngineUsed("builtin-attack-path@0.1")
                    .setRawTool("builtin-attack-path")
                    .setFingerprint("ap|" + p.id() + "|" + p.nodeIds()));
        }
        return out;
    }

    private boolean isEntry(FindingDraft f) {
        return f.getExposure() == Exposure.PUBLIC
                || (f.getSubCategory() != null && (f.getSubCategory().contains("PUBLIC")
                || f.getSubCategory().contains("OPEN_SG")
                || f.getSubCategory().contains("UNPROTECTED")
                || f.getSubCategory().contains("PUBLIC_EDGE")))
                || (f.getCategory() == FindingCategory.NETWORK && f.getSeverity().ordinal() <= Severity.HIGH.ordinal())
                || (f.getCategory() == FindingCategory.ZERO_TRUST && f.getSeverity().ordinal() <= Severity.HIGH.ordinal());
    }

    private boolean isPrivilege(FindingDraft f) {
        return f.getCategory() == FindingCategory.SECRET
                || (f.getSubCategory() != null && (f.getSubCategory().contains("IAM_WILDCARD")
                || f.getSubCategory().contains("HARDCODED")
                || f.getSubCategory().contains("VERIFIED")))
                || (f.getCategory() == FindingCategory.SAST && f.getSeverity() == Severity.CRITICAL);
    }

    private boolean isImpact(FindingDraft f) {
        return (f.getCategory() == FindingCategory.CVE || f.getCategory() == FindingCategory.SCA)
                && f.getSeverity().ordinal() <= Severity.HIGH.ordinal()
                || (f.getSubCategory() != null && f.getSubCategory().contains("PUBLIC_DB"))
                || (f.getCategory() == FindingCategory.ZERO_TRUST && f.getSeverity() == Severity.CRITICAL);
    }

    private boolean isBlindSpot(FindingDraft f) {
        return f.getCategory() == FindingCategory.AGENT_GAP
                && ("AGENT_MISSING".equals(f.getSubCategory())
                || "EDR_MISSING".equals(f.getSubCategory())
                || "AGENT_UNHEALTHY".equals(f.getSubCategory()));
    }

    private void addNode(Map<String, Node> nodes, FindingDraft f, String kind) {
        String id = nodeId(f);
        nodes.putIfAbsent(id, new Node(id, shortLabel(f), kind,
                f.getSeverity() == null ? "UNKNOWN" : f.getSeverity().name()));
    }

    private String nodeId(FindingDraft f) {
        return f.getFingerprint() != null ? f.getFingerprint() : ("n|" + f.getTitle());
    }

    private String shortLabel(FindingDraft f) {
        String t = f.getTitle() == null ? f.getCategory().name() : f.getTitle();
        return t.length() > 60 ? t.substring(0, 57) + "…" : t;
    }

    private Severity worst(Severity... sevs) {
        Severity w = Severity.INFO;
        for (Severity s : sevs) {
            if (s != null && s.ordinal() < w.ordinal()) w = s;
        }
        return w;
    }

    private List<Edge> dedupeEdges(List<Edge> edges) {
        Set<String> seen = new LinkedHashSet<>();
        List<Edge> out = new ArrayList<>();
        for (Edge e : edges) {
            String k = e.from() + ">" + e.to() + ">" + e.relation();
            if (seen.add(k)) out.add(e);
        }
        return out;
    }
}
