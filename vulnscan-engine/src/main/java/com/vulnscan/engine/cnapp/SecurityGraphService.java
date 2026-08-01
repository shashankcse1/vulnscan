package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Wiz-style security graph: enrich edges (identity→data, network→compute) and query blast radius.
 */
@Service
public class SecurityGraphService {

    private static final Logger log = LoggerFactory.getLogger(SecurityGraphService.class);

    private static final Pattern ARN = Pattern.compile("arn:aws:[a-z0-9-]+:[a-z0-9-]*:\\d*:([a-zA-Z0-9_./-]+:)?([a-zA-Z0-9_./-]+)");
    private static final Pattern S3_REF = Pattern.compile("(?i)(s3://[a-z0-9.-]+|[a-z0-9.-]+\\.s3[.-])");

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final EdrAgentRepository agentRepository;
    private final HostVulnRepository hostVulnRepository;
    private final FindingRepository findingRepository;
    private final AttackPathRankerService attackPathRankerService;
    private final PathToxicComboService pathToxicComboService;
    private final com.vulnscan.engine.runtime.RuntimeIngestService runtimeIngestService;
    private final AccessGraphService accessGraphService;
    private final DetectPathOpsService detectPathOpsService;
    private final DetectRemediationService detectRemediationService;
    private final IdentityDepthService identityDepthService;

    public SecurityGraphService(CloudAssetRepository assetRepository,
                                CloudAssetEdgeRepository edgeRepository,
                                EdrAgentRepository agentRepository,
                                HostVulnRepository hostVulnRepository,
                                FindingRepository findingRepository,
                                AttackPathRankerService attackPathRankerService,
                                PathToxicComboService pathToxicComboService,
                                com.vulnscan.engine.runtime.RuntimeIngestService runtimeIngestService,
                                AccessGraphService accessGraphService,
                                DetectPathOpsService detectPathOpsService,
                                DetectRemediationService detectRemediationService,
                                IdentityDepthService identityDepthService) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.agentRepository = agentRepository;
        this.hostVulnRepository = hostVulnRepository;
        this.findingRepository = findingRepository;
        this.attackPathRankerService = attackPathRankerService;
        this.pathToxicComboService = pathToxicComboService;
        this.runtimeIngestService = runtimeIngestService;
        this.accessGraphService = accessGraphService;
        this.detectPathOpsService = detectPathOpsService;
        this.detectRemediationService = detectRemediationService;
        this.identityDepthService = identityDepthService;
    }

    @Transactional
    public Map<String, Object> enrich() {
        return enrich(null);
    }

    @Transactional
    public Map<String, Object> enrich(UUID tenantId) {
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        List<CloudAssetEntity> iam = new ArrayList<>();
        List<CloudAssetEntity> data = new ArrayList<>();
        List<CloudAssetEntity> compute = new ArrayList<>();
        List<CloudAssetEntity> network = new ArrayList<>();
        Map<String, CloudAssetEntity> byExt = new LinkedHashMap<>();
        Map<String, CloudAssetEntity> byName = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets) {
            if (a.getExternalId() != null) byExt.put(a.getExternalId().toLowerCase(Locale.ROOT), a);
            if (a.getName() != null) byName.put(a.getName().toLowerCase(Locale.ROOT), a);
            String t = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
            if (t.contains("iam") || t.contains("role") || t.contains("user") || t.contains("service-account")
                    || t.contains("principal") || t.contains("entra") || t.contains("binding")
                    || t.contains("clusterrole")) {
                iam.add(a);
            } else if (t.contains("s3") || t.contains("storage") || t.contains("gcs") || t.contains("sql")
                    || t.contains("rds") || t.contains("keyvault") || t.contains("dynamodb")
                    || t.contains("secret") || t.contains("kms") || t.contains("ssm-parameter")) {
                data.add(a);
            } else if (t.contains("ec2") || t.equals("vm") || t.equals("gce") || t.contains("lambda")
                    || t.contains("function") || t.contains("webapp") || t.contains("elb")
                    || t.equals("cluster") || t.contains("eks") || t.contains("aks") || t.contains("gke")
                    || t.contains("ecs")) {
                compute.add(a);
            } else if (t.contains("security-group") || t.equals("nsg") || t.equals("firewall") || t.equals("vpc")) {
                network.add(a);
            }
        }
        int linked = 0;
        // Policy-derived can-access from IAM metadata ARNs / S3 refs
        for (CloudAssetEntity i : iam) {
            String meta = i.getMetadataJson() == null ? "" : i.getMetadataJson();
            Matcher arnM = ARN.matcher(meta);
            Set<String> seen = new LinkedHashSet<>();
            while (arnM.find()) {
                String resource = arnM.group(2);
                if (resource == null || !seen.add(resource)) continue;
                CloudAssetEntity target = byExt.get(resource.toLowerCase(Locale.ROOT));
                if (target == null) target = byName.get(resource.toLowerCase(Locale.ROOT));
                if (target != null && linkIfAbsent(i.getId(), target.getId(), "can-access")) linked++;
            }
            Matcher s3m = S3_REF.matcher(meta);
            while (s3m.find()) {
                String ref = s3m.group().toLowerCase(Locale.ROOT).replace("s3://", "");
                int dot = ref.indexOf('.');
                String bucket = dot > 0 ? ref.substring(0, dot) : ref;
                CloudAssetEntity target = byName.get(bucket);
                if (target == null) target = byExt.get("s3://" + bucket);
                if (target != null && linkIfAbsent(i.getId(), target.getId(), "can-access")) linked++;
            }
            // Admin / wildcard roles fan-out to same-account data (capped)
            String ml = meta.toLowerCase(Locale.ROOT);
            if (ml.contains("administratoraccess") || ml.contains("\"action\":\"*\"") || ml.contains("\"*:*\"")
                    || ml.contains("\"roledefinitionname\":\"owner\"") || ml.contains("roles/owner")
                    || ml.contains("cluster-admin")) {
                int n = 0;
                for (CloudAssetEntity d : data) {
                    if (!sameAccount(i, d) && !"k8s".equalsIgnoreCase(i.getProvider())) continue;
                    if (linkIfAbsent(i.getId(), d.getId(), "admin-of")) linked++;
                    if (++n >= 8) break;
                }
            }
        }
        // Identity can-access data (same account) — limited fan-out
        for (CloudAssetEntity i : iam) {
            int n = 0;
            for (CloudAssetEntity d : data) {
                if (!sameAccount(i, d)) continue;
                if (linkIfAbsent(i.getId(), d.getId(), "can-access")) linked++;
                if (++n >= 5) break;
            }
        }
        // Network controls protect compute
        for (CloudAssetEntity n : network) {
            for (CloudAssetEntity c : compute) {
                if (!sameAccount(n, c)) continue;
                if (sameRegion(n, c) && linkIfAbsent(n.getId(), c.getId(), "controls")) linked++;
            }
        }
        // Open SG → exposed-by-sg on public compute
        for (CloudAssetEntity n : network) {
            String t = n.getAssetType() == null ? "" : n.getAssetType().toLowerCase(Locale.ROOT);
            if (!t.contains("security-group") && !t.equals("nsg") && !t.equals("firewall")) continue;
            String meta = n.getMetadataJson() == null ? "" : n.getMetadataJson();
            boolean open = meta.contains("0.0.0.0/0") || meta.contains("::/0");
            if (!open) continue;
            for (CloudAssetEntity c : compute) {
                if (!sameAccount(n, c) || !sameRegion(n, c)) continue;
                if (linkIfAbsent(n.getId(), c.getId(), "exposed-by-sg")) linked++;
                if (c.isPublicExposure() && linkIfAbsent(c.getId(), n.getId(), "uses-sg")) linked++;
            }
        }
        // Public compute reaches data in account
        for (CloudAssetEntity c : compute) {
            if (!c.isPublicExposure()) continue;
            for (CloudAssetEntity d : data) {
                if (!sameAccount(c, d)) continue;
                if (linkIfAbsent(c.getId(), d.getId(), "reaches-data")) linked++;
            }
        }
        // Classified DSPM assets — compute/identity → contains-sensitive
        for (CloudAssetEntity d : data) {
            String tags = d.getTagsJson() == null ? "" : d.getTagsJson().toLowerCase(Locale.ROOT);
            String meta = d.getMetadataJson() == null ? "" : d.getMetadataJson().toLowerCase(Locale.ROOT);
            if (!(tags.contains("classification") || tags.contains("\"pii\"") || tags.contains("\"pci\"")
                    || meta.contains("\"classification\""))) {
                continue;
            }
            int n = 0;
            for (CloudAssetEntity c : compute) {
                if (!sameAccount(c, d)) continue;
                if (linkIfAbsent(c.getId(), d.getId(), "contains-sensitive")) linked++;
                if (++n >= 6) break;
            }
            for (CloudAssetEntity i : iam) {
                if (!sameAccount(i, d)) continue;
                if (linkIfAbsent(i.getId(), d.getId(), "contains-sensitive")) linked++;
            }
        }
        Map<String, Object> toxic = pathToxicComboService.evaluateReport(tenantId);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("assets", assets.size());
        m.put("edgesAdded", linked);
        m.put("edgeCount", edgeRepository.count());
        m.put("relationCounts", relationCounts(assets));
        m.put("toxicPathCount", toxic.get("count"));
        m.put("toxicPaths", toxic.get("toxicPaths"));
        m.put("tenantId", tenantId == null ? null : tenantId.toString());
        return m;
    }

    public Map<String, Object> query(String assetId, int depth) {
        return query(assetId, depth, null);
    }

    public Map<String, Object> query(String assetId, int depth, UUID tenantId) {
        int d = Math.max(1, Math.min(depth, 4));
        UUID id = UUID.fromString(assetId);
        CloudAssetEntity root = assetRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Asset not found"));
        if (!TenantScope.visible(root.getTenantId(), tenantId)) {
            throw new IllegalArgumentException("Asset not found");
        }
        Set<UUID> scope = loadAssets(tenantId).stream().map(CloudAssetEntity::getId)
                .collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new));
        Set<UUID> seen = new LinkedHashSet<>();
        List<Map<String, Object>> nodes = new ArrayList<>();
        List<Map<String, Object>> edgeViews = new ArrayList<>();
        walk(root.getId(), d, seen, nodes, edgeViews, scope);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("root", view(root));
        m.put("nodes", nodes);
        m.put("edges", edgeViews);
        m.put("blastRadius", nodes.size());
        m.put("agentCovered", agentCovered(root));
        m.put("hostVulns", hostVulnRepository.findByHostnameIgnoreCase(
                root.getName() == null ? "" : root.getName()).size());
        return m;
    }

    public Map<String, Object> issuesQueue() {
        return issuesQueue(null);
    }

    public Map<String, Object> issuesQueue(UUID tenantId) {
        List<Map<String, Object>> issues = new ArrayList<>();
        // 1) Public exposure / DSPM
        for (CloudAssetEntity a : loadAssets(tenantId)) {
            if (!a.isPublicExposure()) continue;
            boolean agent = agentCovered(a);
            String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
            boolean data = type.contains("s3") || type.contains("storage") || type.contains("gcs")
                    || type.contains("sql") || type.contains("rds");
            Map<String, Object> issue = new LinkedHashMap<>();
            issue.put("assetId", a.getId().toString());
            issue.put("title", (data ? "Public data exposure: " : "Public exposure: ") + a.getName());
            issue.put("severity", data || !agent ? "CRITICAL" : "HIGH");
            issue.put("provider", a.getProvider());
            issue.put("type", a.getAssetType());
            issue.put("agentCovered", agent);
            issue.put("category", data ? "DSPM" : "EXPOSURE");
            List<String> owners = AttackPathRankerService.ownersFromTags(a.getTagsJson());
            issue.put("owners", owners);
            issue.put("assignee", owners.isEmpty() ? null : owners.get(0));
            issues.add(issue);
            if (issues.size() >= 80) break;
        }
        // 2) Open findings: toxic combos, CIEM, agentless
        List<FindingEntity> topFindings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        for (FindingEntity f : topFindings) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String sub = f.getSubCategory() == null ? "" : f.getSubCategory();
            boolean toxic = f.getCategory() == FindingCategory.CORRELATION || sub.contains("TOXIC");
            boolean ciem = sub.contains("IAM_") || sub.contains("CIEM");
            boolean agentless = sub.contains("AGENTLESS");
            boolean dspm = sub.contains("DSPM");
            boolean k8s = sub.contains("K8S_") || sub.contains("CLUSTER_ADMIN") || sub.contains("LATERAL");
            boolean zt = f.getCategory() == FindingCategory.ZERO_TRUST
                    || sub.contains("ZERO_TRUST") || sub.contains("ZT_") || sub.contains("GATEWAY")
                    || sub.contains("ISTIO") || sub.contains("INTENTIONAL_PUBLIC");
            if (!toxic && !ciem && !agentless && !dspm && !k8s && !zt) continue;
            if (f.getSeverity() != Severity.CRITICAL && f.getSeverity() != Severity.HIGH
                    && !(k8s && f.getSeverity() == Severity.MEDIUM)
                    && !(zt && f.getSeverity() == Severity.MEDIUM)) continue;
            Map<String, Object> issue = new LinkedHashMap<>();
            issue.put("findingId", f.getId().toString());
            issue.put("title", f.getTitle());
            issue.put("severity", f.getSeverity() == null ? "HIGH" : f.getSeverity().name());
            issue.put("provider", "");
            issue.put("type", sub);
            issue.put("agentCovered", false);
            issue.put("category", toxic ? "TOXIC_COMBO" : ciem ? "CIEM" : agentless ? "AGENTLESS"
                    : k8s ? "K8S" : zt ? "ZERO_TRUST" : "DSPM");
            issue.put("location", f.getLocation());
            issue.put("riskScore", f.getRiskScore());
            issue.put("assignee", f.getAssignee());
            issue.put("owners", f.getAssignee() == null || f.getAssignee().isBlank()
                    ? List.of() : List.of(f.getAssignee()));
            issues.add(issue);
            if (issues.size() >= 150) break;
        }
        // 3) Top ranked attack paths as Issues
        try {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> paths = (List<Map<String, Object>>) attackPathRankerService
                    .rankedPaths(12, tenantId).getOrDefault("paths", List.of());
            for (Map<String, Object> p : paths) {
                int pathScore = ((Number) p.getOrDefault("score", 0)).intValue();
                if (pathScore < 55) continue;
                Map<String, Object> issue = new LinkedHashMap<>();
                issue.put("assetId", p.get("rootAssetId"));
                issue.put("title", "Attack path: " + String.join(" → ",
                        ((List<?>) p.getOrDefault("path", List.of())).stream()
                                .map(Object::toString).toList()));
                issue.put("severity", p.getOrDefault("severity", "HIGH"));
                issue.put("provider", "");
                issue.put("type", "ATTACK_PATH");
                issue.put("agentCovered", false);
                issue.put("category", "ATTACK_PATH");
                issue.put("riskScore", pathScore);
                issue.put("rationale", p.get("rationale"));
                issue.put("path", p.get("path"));
                issue.put("hopDetails", p.get("hopDetails"));
                issue.put("findingRefs", p.get("findingRefs"));
                issue.put("owners", p.getOrDefault("owners", List.of()));
                issue.put("assignee", p.get("assignee"));
                issues.add(issue);
                if (issues.size() >= 180) break;
            }
        } catch (Exception ex) {
            log.warn("Issues queue: ranked-paths evaluation skipped: {}", ex.getMessage());
        }
        // 4) Live path-toxic evaluation (no scan required)
        try {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> toxic = (List<Map<String, Object>>) pathToxicComboService
                    .evaluateReport(tenantId).getOrDefault("toxicPaths", List.of());
            for (Map<String, Object> t : toxic) {
                issues.add(t);
                if (issues.size() >= 200) break;
            }
        } catch (Exception ex) {
            log.warn("Issues queue: toxic-path evaluation skipped: {}", ex.getMessage());
        }
        // 5) Open-source runtime cues: Falco alerts + osquery sensitive-listener detections
        try {
            for (Map<String, Object> r : runtimeIngestService.issueCues(20)) {
                issues.add(r);
                if (issues.size() >= 220) break;
            }
            for (Map<String, Object> r : runtimeIngestService.osqueryIssueCues(20)) {
                issues.add(r);
                if (issues.size() >= 220) break;
            }
        } catch (Exception ex) {
            log.warn("Issues queue: runtime (Falco/osquery) cues skipped: {}", ex.getMessage());
        }
        // 6) Access Graph pack: ACCESS_PATH cues (admin-NHI→public-data, unused-admin, principal→public-bucket)
        try {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> accessIssues = (List<Map<String, Object>>) accessGraphService
                    .accessPathIssues(30, tenantId).getOrDefault("issues", List.of());
            for (Map<String, Object> a : accessIssues) {
                issues.add(a);
                if (issues.size() >= 240) break;
            }
        } catch (Exception ex) {
            log.warn("Issues queue: access-graph (ACCESS_PATH) cues skipped: {}", ex.getMessage());
        }
        // 7) Wave 7/8 Detect cues: toxic scoreboard, owner gaps, sensor drift, unused entitlements, image fan-out
        try {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> board = (List<Map<String, Object>>) detectPathOpsService
                    .toxicScoreboard(8, tenantId).getOrDefault("scoreboard", List.of());
            for (Map<String, Object> row : board) {
                Map<String, Object> issue = new LinkedHashMap<>(row);
                issue.putIfAbsent("category", "TOXIC_SCOREBOARD");
                issue.putIfAbsent("title", row.getOrDefault("title", "Toxic scoreboard item"));
                issues.add(issue);
                if (issues.size() >= 260) break;
            }
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> ownerGaps = (List<Map<String, Object>>) detectPathOpsService
                    .ownerCoverage(tenantId).getOrDefault("gaps", List.of());
            for (Map<String, Object> g : ownerGaps) {
                if (!Boolean.TRUE.equals(g.get("public"))) continue;
                Map<String, Object> issue = new LinkedHashMap<>(g);
                issue.put("category", "OWNER_GAP");
                issue.put("title", "Public asset without owner: " + g.getOrDefault("name", "?"));
                issues.add(issue);
                if (issues.size() >= 270) break;
            }
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> drift = (List<Map<String, Object>>) detectPathOpsService
                    .sensorVersionDrift(8, tenantId).getOrDefault("items", List.of());
            for (Map<String, Object> d : drift) {
                Map<String, Object> issue = new LinkedHashMap<>(d);
                issue.put("category", "SENSOR_DRIFT");
                issue.put("title", "EDR sensor behind median: " + d.getOrDefault("hostname", "?"));
                issues.add(issue);
                if (issues.size() >= 280) break;
            }
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> unused = (List<Map<String, Object>>) detectRemediationService
                    .unusedEntitlementBurnDown(8, tenantId).getOrDefault("items", List.of());
            for (Map<String, Object> u : unused) {
                Map<String, Object> issue = new LinkedHashMap<>(u);
                issue.put("category", "UNUSED_ENTITLEMENT");
                issue.put("title", "Unused identity: " + u.getOrDefault("name", "?"));
                issues.add(issue);
                if (issues.size() >= 290) break;
            }
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> fan = (List<Map<String, Object>>) detectRemediationService
                    .imageCveFanOut(8, tenantId).getOrDefault("items", List.of());
            for (Map<String, Object> img : fan) {
                Map<String, Object> issue = new LinkedHashMap<>(img);
                issue.put("category", "IMAGE_FANOUT");
                issue.put("title", "Vulnerable image fan-out: " + img.getOrDefault("image", "?"));
                issues.add(issue);
                if (issues.size() >= 300) break;
            }
        } catch (Exception ex) {
            log.warn("Issues queue: Wave7 detect cues skipped: {}", ex.getMessage());
        }
        // 8) Wave 9 Identity depth: SoD conflicts + standing admin cues
        try {
            for (Map<String, Object> cue : identityDepthService.issueCues(12, tenantId)) {
                issues.add(cue);
                if (issues.size() >= 320) break;
            }
        } catch (Exception ex) {
            log.warn("Issues queue: Wave9 identity cues skipped: {}", ex.getMessage());
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("issues", issues);
        m.put("count", issues.size());
        m.put("tenantId", tenantId == null ? null : tenantId.toString());
        return m;
    }

    private List<CloudAssetEntity> loadAssets(UUID tenantId) {
        return tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private void walk(UUID id, int depth, Set<UUID> seen, List<Map<String, Object>> nodes,
                      List<Map<String, Object>> edgeViews, Set<UUID> scope) {
        if (depth < 0 || !seen.add(id) || !scope.contains(id)) return;
        assetRepository.findById(id).ifPresent(a -> nodes.add(view(a)));
        if (depth == 0) return;
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (e.getFromAssetId().equals(id) && scope.contains(e.getToAssetId())) {
                edgeViews.add(Map.of("from", e.getFromAssetId().toString(),
                        "to", e.getToAssetId().toString(), "relation", e.getRelation()));
                walk(e.getToAssetId(), depth - 1, seen, nodes, edgeViews, scope);
            } else if (e.getToAssetId().equals(id) && scope.contains(e.getFromAssetId())) {
                edgeViews.add(Map.of("from", e.getFromAssetId().toString(),
                        "to", e.getToAssetId().toString(), "relation", e.getRelation()));
                walk(e.getFromAssetId(), depth - 1, seen, nodes, edgeViews, scope);
            }
        }
    }

    private boolean linkIfAbsent(UUID from, UUID to, String relation) {
        if (from.equals(to)) return false;
        if (edgeRepository.existsByFromAssetIdAndToAssetIdAndRelation(from, to, relation)) return false;
        CloudAssetEdgeEntity e = new CloudAssetEdgeEntity();
        e.setId(UUID.randomUUID());
        e.setFromAssetId(from);
        e.setToAssetId(to);
        e.setRelation(relation);
        edgeRepository.save(e);
        return true;
    }

    private Map<String, Long> relationCounts(List<CloudAssetEntity> assets) {
        Set<UUID> ids = new LinkedHashSet<>();
        for (CloudAssetEntity a : assets) ids.add(a.getId());
        Map<String, Long> m = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!ids.contains(e.getFromAssetId()) || !ids.contains(e.getToAssetId())) continue;
            m.merge(e.getRelation(), 1L, Long::sum);
        }
        return m;
    }

    private boolean agentCovered(CloudAssetEntity a) {
        String name = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
        for (EdrAgentEntity ag : agentRepository.findAll()) {
            if (ag.getHostname() != null && name.contains(ag.getHostname().toLowerCase(Locale.ROOT))) return true;
            if (ag.getHostname() != null && ag.getHostname().equalsIgnoreCase(a.getName())) return true;
        }
        return false;
    }

    private static boolean sameAccount(CloudAssetEntity a, CloudAssetEntity b) {
        if (a.getAccountId() == null || b.getAccountId() == null) {
            return a.getProvider() != null && a.getProvider().equalsIgnoreCase(b.getProvider());
        }
        return a.getAccountId().equals(b.getAccountId());
    }

    private static boolean sameRegion(CloudAssetEntity a, CloudAssetEntity b) {
        if (a.getRegion() == null || b.getRegion() == null) return true;
        return a.getRegion().equalsIgnoreCase(b.getRegion());
    }

    private Map<String, Object> view(CloudAssetEntity a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.getId().toString());
        m.put("name", a.getName());
        m.put("type", a.getAssetType());
        m.put("provider", a.getProvider());
        m.put("public", a.isPublicExposure());
        m.put("region", a.getRegion());
        return m;
    }
}
