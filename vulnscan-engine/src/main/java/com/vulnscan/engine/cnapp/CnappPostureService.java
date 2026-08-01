package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.HostVulnEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wiz-class CNAPP posture: asset coverage, risk scores, multi-hop exposure paths.
 */
@Service
public class CnappPostureService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final EdrAgentRepository agentRepository;
    private final FindingRepository findingRepository;
    private final HostVulnRepository hostVulnRepository;

    public CnappPostureService(CloudAssetRepository assetRepository,
                               CloudAssetEdgeRepository edgeRepository,
                               EdrAgentRepository agentRepository,
                               FindingRepository findingRepository,
                               HostVulnRepository hostVulnRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.agentRepository = agentRepository;
        this.findingRepository = findingRepository;
        this.hostVulnRepository = hostVulnRepository;
    }

    public Map<String, Object> coverage() {
        return coverage(null);
    }

    public Map<String, Object> coverage(UUID tenantId) {
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        List<EdrAgentEntity> agents = agentRepository.findAll();
        Set<String> agentHosts = agents.stream()
                .map(a -> norm(a.getHostname()))
                .filter(h -> !h.isBlank())
                .collect(Collectors.toSet());
        List<FindingEntity> topFindings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        List<HostVulnEntity> hostVulns = hostVulnRepository.findTop200ByOrderByCreatedAtDesc();

        int compute = 0;
        int publicCompute = 0;
        int agented = 0;
        int barePublic = 0;
        List<Map<String, Object>> gaps = new ArrayList<>();
        List<Map<String, Object>> scored = new ArrayList<>();

        for (CloudAssetEntity a : assets) {
            if (!isCompute(a.getAssetType())) continue;
            compute++;
            boolean pub = a.isPublicExposure();
            if (pub) publicCompute++;
            String host = firstHost(a);
            boolean covered = !host.isBlank() && agentHosts.contains(norm(host));
            if (covered) agented++;
            if (pub && !covered) {
                barePublic++;
                if (gaps.size() < 40) {
                    Map<String, Object> g = new LinkedHashMap<>();
                    g.put("assetId", a.getId().toString());
                    g.put("name", a.getName());
                    g.put("type", a.getAssetType());
                    g.put("provider", a.getProvider());
                    g.put("hostname", host);
                    g.put("issue", "Public compute without EDR agent");
                    g.put("risk", "CRITICAL");
                    gaps.add(g);
                }
            }
            int risk = scoreAsset(a, covered, topFindings, hostVulns);
            if (scored.size() < 100) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("assetId", a.getId().toString());
                row.put("name", a.getName());
                row.put("type", a.getAssetType());
                row.put("provider", a.getProvider());
                row.put("public", pub);
                row.put("agentCovered", covered);
                row.put("riskScore", risk);
                scored.add(row);
            }
        }
        scored.sort((x, y) -> Integer.compare((Integer) y.get("riskScore"), (Integer) x.get("riskScore")));

        int agentlessTagged = 0;
        int publicAgentless = 0;
        int imageAssets = 0;
        int imageAgentless = 0;
        int runsVulnImage = 0;
        int diskVolumes = 0;
        int snapshotAssets = 0;
        int snapshotAgentless = 0;
        for (CloudAssetEntity a : assets) {
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson();
            String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
            if (type.contains("container-image")
                    || (a.getExternalId() != null && a.getExternalId().toLowerCase(Locale.ROOT).startsWith("sha256:"))) {
                imageAssets++;
            }
            if (type.contains("ebs-volume") || type.contains("managed-disk") || type.contains("persistent-disk")) {
                diskVolumes++;
            }
            if (type.contains("snapshot")) snapshotAssets++;
            if (tags.contains("\"imageAgentless\"") || tags.contains("imageCveCount")) imageAgentless++;
            if (tags.contains("runsVulnerableImage") || tags.contains("runsKevImage")) runsVulnImage++;
            if (tags.contains("\"snapshotAgentless\"") || tags.contains("hasAttachedDisk")) snapshotAgentless++;
            if (!tags.contains("\"agentless\"")) continue;
            agentlessTagged++;
            if (a.isPublicExposure()) publicAgentless++;
        }

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("computeAssets", compute);
        m.put("publicCompute", publicCompute);
        m.put("agentedCompute", agented);
        m.put("barePublicCompute", barePublic);
        m.put("coveragePercent", compute == 0 ? 100.0 : Math.round(1000.0 * agented / compute) / 10.0);
        m.put("edrAgents", agents.size());
        m.put("hostVulns", hostVulns.size());
        m.put("criticalHostVulns", hostVulnRepository.countBySeverity("CRITICAL")
                + hostVulnRepository.countBySeverity("critical"));
        m.put("agentlessBoundAssets", agentlessTagged);
        m.put("publicAgentlessAssets", publicAgentless);
        m.put("containerImages", imageAssets);
        m.put("imageAgentlessAssets", imageAgentless);
        m.put("workloadsRunningVulnerableImages", runsVulnImage);
        m.put("diskVolumes", diskVolumes);
        m.put("snapshotAssets", snapshotAssets);
        m.put("snapshotAgentlessAssets", snapshotAgentless);
        m.put("agentlessMode", "provider-cli");
        m.put("gaps", gaps);
        m.put("topRiskAssets", scored.stream().limit(25).toList());
        m.put("attackPaths", inventoryAttackPaths(tenantId));
        m.put("tenantId", tenantId == null ? null : tenantId.toString());
        return m;
    }

    public List<Map<String, Object>> inventoryAttackPaths() {
        return inventoryAttackPaths(null);
    }

    public List<Map<String, Object>> inventoryAttackPaths(UUID tenantId) {
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        Set<UUID> assetIds = assets.stream().map(CloudAssetEntity::getId).collect(Collectors.toSet());
        List<CloudAssetEdgeEntity> edges = edgeRepository.findAll().stream()
                .filter(e -> assetIds.contains(e.getFromAssetId()) && assetIds.contains(e.getToAssetId()))
                .toList();
        Map<UUID, CloudAssetEntity> byId = assets.stream()
                .collect(Collectors.toMap(CloudAssetEntity::getId, a -> a, (a, b) -> a, LinkedHashMap::new));
        Map<UUID, List<CloudAssetEdgeEntity>> out = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edges) {
            out.computeIfAbsent(e.getFromAssetId(), k -> new ArrayList<>()).add(e);
        }
        Set<String> agentHosts = agentRepository.findAll().stream()
                .map(a -> norm(a.getHostname())).collect(Collectors.toSet());
        Map<String, Long> hostCve = new TreeMap<>();
        for (HostVulnEntity v : hostVulnRepository.findTop200ByOrderByCreatedAtDesc()) {
            hostCve.merge(norm(v.getHostname()), 1L, Long::sum);
        }

        List<Map<String, Object>> paths = new ArrayList<>();
        for (CloudAssetEntity a : assets) {
            if (!a.isPublicExposure()) continue;
            if (paths.size() >= 40) break;
            List<String> hop = new ArrayList<>();
            hop.add("internet");
            hop.add(a.getAssetType() + ":" + nullSafe(a.getName()));
            String risk = "HIGH";
            String rationale = "Public asset reachable from internet";

            // Follow contains/uses-sg edges one hop
            for (CloudAssetEdgeEntity e : out.getOrDefault(a.getId(), List.of())) {
                CloudAssetEntity to = byId.get(e.getToAssetId());
                if (to == null) continue;
                hop.add(e.getRelation() + "→" + to.getAssetType() + ":" + nullSafe(to.getName()));
            }
            // Also find SG → instance reverse: edges from account/sg that contain this asset
            for (CloudAssetEdgeEntity e : edges) {
                if (!a.getId().equals(e.getToAssetId())) continue;
                CloudAssetEntity from = byId.get(e.getFromAssetId());
                if (from == null) continue;
                if ("security-group".equals(from.getAssetType()) || "nsg".equals(from.getAssetType())
                        || "firewall".equals(from.getAssetType())) {
                    hop.add(1, from.getAssetType() + ":" + nullSafe(from.getName()));
                    risk = "CRITICAL";
                    rationale = "Public entry via open network control " + from.getName();
                    break;
                }
            }

            String host = firstHost(a);
            if (!host.isBlank() && !agentHosts.contains(norm(host))) {
                hop.add("no-edr:" + host);
                risk = "CRITICAL";
                rationale += "; missing EDR agent";
            }
            long cves = hostCve.getOrDefault(norm(host), 0L);
            if (cves == 0 && a.getExternalId() != null) {
                cves = hostCve.getOrDefault(norm(a.getExternalId()), 0L);
            }
            if (cves > 0) {
                hop.add("host-cves:" + cves);
                risk = "CRITICAL";
                rationale += "; " + cves + " host CVE(s) (Inspector/EDR)";
            }
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson();
            if (tags.contains("\"agentless\"")) {
                hop.add("agentless-bound");
                risk = "CRITICAL";
                rationale += "; provider agentless findings bound";
            }

            Map<String, Object> p = new LinkedHashMap<>();
            p.put("assetId", a.getId().toString());
            p.put("name", a.getName());
            p.put("type", a.getAssetType());
            p.put("provider", a.getProvider());
            p.put("path", hop);
            p.put("risk", risk);
            p.put("rationale", rationale);
            paths.add(p);
        }
        return paths;
    }

    private List<CloudAssetEntity> loadAssets(UUID tenantId) {
        return tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private int scoreAsset(CloudAssetEntity a, boolean covered, List<FindingEntity> findings, List<HostVulnEntity> vulns) {
        int score = 10;
        if (a.isPublicExposure()) score += 40;
        if (!covered && isCompute(a.getAssetType())) score += 25;
        String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
        if (tags.contains("\"agentless\"")) {
            score += 15;
            if (tags.contains("critical")) score += 10;
        }
        String host = norm(firstHost(a));
        String name = norm(a.getName());
        for (HostVulnEntity v : vulns) {
            if (norm(v.getHostname()).equals(host) || norm(v.getHostname()).equals(name)) {
                score += "CRITICAL".equalsIgnoreCase(v.getSeverity()) ? 20 : 10;
                if (v.isExploited()) score += 15;
            }
        }
        for (FindingEntity f : findings) {
            if (f.getLocation() == null) continue;
            String loc = f.getLocation().toLowerCase(Locale.ROOT);
            if ((a.getExternalId() != null && loc.contains(a.getExternalId().toLowerCase(Locale.ROOT)))
                    || (a.getName() != null && loc.contains(a.getName().toLowerCase(Locale.ROOT)))) {
                if (f.getSeverity() == Severity.CRITICAL) score += 15;
                else if (f.getSeverity() == Severity.HIGH) score += 8;
            }
        }
        return Math.min(score, 100);
    }

    private static boolean isCompute(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.equals("ec2") || t.equals("vm") || t.equals("gce") || t.equals("aks-node")
                || t.equals("eks-node") || t.equals("instance") || t.equals("compute")
                || t.contains("function") || t.equals("lambda") || t.equals("cloud-run");
    }

    private static String firstHost(CloudAssetEntity a) {
        if (a.getName() != null && a.getName().contains(".")) return a.getName();
        String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson();
        for (String key : List.of("PrivateDnsName", "computerDnsName", "hostname", "name")) {
            int i = meta.indexOf("\"" + key + "\"");
            if (i < 0) continue;
            int colon = meta.indexOf(':', i);
            int q1 = meta.indexOf('"', colon + 1);
            int q2 = meta.indexOf('"', q1 + 1);
            if (q1 >= 0 && q2 > q1) return meta.substring(q1 + 1, q2);
        }
        return a.getName() == null ? "" : a.getName();
    }

    private static String norm(String s) {
        return s == null ? "" : s.trim().toLowerCase(Locale.ROOT);
    }

    private static String nullSafe(String s) {
        return s == null ? "?" : s;
    }
}
