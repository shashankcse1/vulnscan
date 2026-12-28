package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrAlertEntity;
import com.vulnscan.core.entity.EdrIncidentEntity;
import com.vulnscan.core.entity.EdrIocEntity;
import com.vulnscan.core.entity.EdrPolicyEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.entity.HostVulnEntity;
import com.vulnscan.core.entity.IastEventEntity;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import com.vulnscan.engine.cnapp.CnappQueryLimits;
import com.vulnscan.engine.cnapp.AccessGraphService;
import com.vulnscan.engine.cnapp.AgentlessCloudService;
import com.vulnscan.engine.cnapp.AiSpmService;
import com.vulnscan.engine.cnapp.AttackPathRankerService;
import com.vulnscan.engine.cnapp.AttackSurfaceService;
import com.vulnscan.engine.cnapp.CloudDetectionService;
import com.vulnscan.engine.cnapp.CloudEdrCoverageService;
import com.vulnscan.engine.cnapp.CnappPostureService;
import com.vulnscan.engine.cnapp.CodeToCloudService;
import com.vulnscan.engine.cnapp.CompliancePackService;
import com.vulnscan.engine.cnapp.ContinuousCnappService;
import com.vulnscan.engine.cnapp.DspmService;
import com.vulnscan.engine.cnapp.ExecutiveBriefService;
import com.vulnscan.engine.cnapp.GraphQueryService;
import com.vulnscan.engine.cnapp.IdentityRiskService;
import com.vulnscan.engine.cnapp.NhiGovernanceService;
import com.vulnscan.engine.cnapp.ImageAgentlessService;
import com.vulnscan.engine.cnapp.K8sCloudLinker;
import com.vulnscan.engine.cnapp.LateralMovementService;
import com.vulnscan.engine.cnapp.PostureScoreService;
import com.vulnscan.engine.cnapp.SecretBlastRadiusService;
import com.vulnscan.engine.cnapp.SecurityGraphService;
import com.vulnscan.engine.cnapp.SnapshotAgentlessService;
import com.vulnscan.engine.cnapp.ThreatIntelCorrelateService;
import com.vulnscan.engine.cnapp.VulnPrioritizationService;
import com.vulnscan.engine.cnapp.ZeroTrustPostureService;
import com.vulnscan.engine.edr.EdrConsoleService;
import com.vulnscan.engine.edr.EdrDeepConsoleService;
import com.vulnscan.engine.iast.IastIngestService;
import com.vulnscan.engine.inventory.CloudInventoryService;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProwlerRunner;
import com.vulnscan.engine.remediation.PlaybookService;
import com.vulnscan.engine.runtime.RuntimeIngestService;
import com.vulnscan.engine.sla.FindingSlaService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
public class InventoryEdrIastController {

    private final CloudInventoryService inventoryService;
    private final CnappPostureService cnappPostureService;
    private final CompliancePackService compliancePackService;
    private final SecurityGraphService securityGraphService;
    private final GraphQueryService graphQueryService;
    private final AttackPathRankerService attackPathRankerService;
    private final CiemEntitlementService ciemEntitlementService;
    private final AccessGraphService accessGraphService;
    private final CodeToCloudService codeToCloudService;
    private final AgentlessCloudService agentlessCloudService;
    private final ImageAgentlessService imageAgentlessService;
    private final SnapshotAgentlessService snapshotAgentlessService;
    private final K8sCloudLinker k8sCloudLinker;
    private final FindingSlaService findingSlaService;
    private final PlaybookService playbookService;
    private final EdrConsoleService edrConsoleService;
    private final EdrDeepConsoleService edrDeepConsoleService;
    private final IastIngestService iastIngestService;
    private final ZeroTrustPostureService zeroTrustPostureService;
    private final CloudEdrCoverageService cloudEdrCoverageService;
    private final DspmService dspmService;
    private final RuntimeIngestService runtimeIngestService;
    private final ProwlerRunner prowlerRunner;
    private final ContinuousCnappService continuousCnappService;
    private final PostureScoreService postureScoreService;
    private final AttackSurfaceService attackSurfaceService;
    private final AiSpmService aiSpmService;
    private final ThreatIntelCorrelateService threatIntelCorrelateService;
    private final LateralMovementService lateralMovementService;
    private final SecretBlastRadiusService secretBlastRadiusService;
    private final VulnPrioritizationService vulnPrioritizationService;
    private final CloudDetectionService cloudDetectionService;
    private final IdentityRiskService identityRiskService;
    private final ExecutiveBriefService executiveBriefService;
    private final NhiGovernanceService nhiGovernanceService;

    public InventoryEdrIastController(CloudInventoryService inventoryService,
                                      CnappPostureService cnappPostureService,
                                      CompliancePackService compliancePackService,
                                      SecurityGraphService securityGraphService,
                                      GraphQueryService graphQueryService,
                                      AttackPathRankerService attackPathRankerService,
                                      CiemEntitlementService ciemEntitlementService,
                                      AccessGraphService accessGraphService,
                                      CodeToCloudService codeToCloudService,
                                      AgentlessCloudService agentlessCloudService,
                                      ImageAgentlessService imageAgentlessService,
                                      SnapshotAgentlessService snapshotAgentlessService,
                                      K8sCloudLinker k8sCloudLinker,
                                      FindingSlaService findingSlaService,
                                      PlaybookService playbookService,
                                      EdrConsoleService edrConsoleService,
                                      EdrDeepConsoleService edrDeepConsoleService,
                                      IastIngestService iastIngestService,
                                      ZeroTrustPostureService zeroTrustPostureService,
                                      CloudEdrCoverageService cloudEdrCoverageService,
                                      DspmService dspmService,
                                      RuntimeIngestService runtimeIngestService,
                                      ProwlerRunner prowlerRunner,
                                      ContinuousCnappService continuousCnappService,
                                      PostureScoreService postureScoreService,
                                      AttackSurfaceService attackSurfaceService,
                                      AiSpmService aiSpmService,
                                      ThreatIntelCorrelateService threatIntelCorrelateService,
                                      LateralMovementService lateralMovementService,
                                      SecretBlastRadiusService secretBlastRadiusService,
                                      VulnPrioritizationService vulnPrioritizationService,
                                      CloudDetectionService cloudDetectionService,
                                      IdentityRiskService identityRiskService,
                                      ExecutiveBriefService executiveBriefService,
                                      NhiGovernanceService nhiGovernanceService) {
        this.inventoryService = inventoryService;
        this.cnappPostureService = cnappPostureService;
        this.compliancePackService = compliancePackService;
        this.securityGraphService = securityGraphService;
        this.graphQueryService = graphQueryService;
        this.attackPathRankerService = attackPathRankerService;
        this.ciemEntitlementService = ciemEntitlementService;
        this.accessGraphService = accessGraphService;
        this.codeToCloudService = codeToCloudService;
        this.agentlessCloudService = agentlessCloudService;
        this.imageAgentlessService = imageAgentlessService;
        this.snapshotAgentlessService = snapshotAgentlessService;
        this.k8sCloudLinker = k8sCloudLinker;
        this.findingSlaService = findingSlaService;
        this.playbookService = playbookService;
        this.edrConsoleService = edrConsoleService;
        this.edrDeepConsoleService = edrDeepConsoleService;
        this.iastIngestService = iastIngestService;
        this.zeroTrustPostureService = zeroTrustPostureService;
        this.cloudEdrCoverageService = cloudEdrCoverageService;
        this.dspmService = dspmService;
        this.runtimeIngestService = runtimeIngestService;
        this.prowlerRunner = prowlerRunner;
        this.continuousCnappService = continuousCnappService;
        this.postureScoreService = postureScoreService;
        this.attackSurfaceService = attackSurfaceService;
        this.aiSpmService = aiSpmService;
        this.threatIntelCorrelateService = threatIntelCorrelateService;
        this.lateralMovementService = lateralMovementService;
        this.secretBlastRadiusService = secretBlastRadiusService;
        this.vulnPrioritizationService = vulnPrioritizationService;
        this.cloudDetectionService = cloudDetectionService;
        this.identityRiskService = identityRiskService;
        this.executiveBriefService = executiveBriefService;
        this.nhiGovernanceService = nhiGovernanceService;
    }

    @GetMapping("/inventory/graph")
    public Map<String, Object> inventoryGraph() {
        UUID tenantId = AuthContext.tenantId();
        Map<String, Object> graph = new LinkedHashMap<>(inventoryService.graph(tenantId));
        graph.put("attackPaths", cnappPostureService.inventoryAttackPaths(tenantId));
        return graph;
    }

    @GetMapping("/inventory/coverage")
    public Map<String, Object> inventoryCoverage() {
        return cnappPostureService.coverage(AuthContext.tenantId());
    }

    @PostMapping("/inventory/graph/enrich")
    public Map<String, Object> enrichGraph() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return securityGraphService.enrich(AuthContext.tenantId());
    }

    @PostMapping("/inventory/ingest")
    public Map<String, Object> inventoryIngest(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> result = new LinkedHashMap<>(inventoryService.ingest(body, AuthContext.tenantId()));
        boolean enrich = body != null && Boolean.TRUE.equals(body.get("enrich"));
        if (enrich) {
            result.put("enrich", securityGraphService.enrich(AuthContext.tenantId()));
        }
        return result;
    }

    @PostMapping("/inventory/assets/{id}/owners")
    public Map<String, Object> setAssetOwners(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        List<String> owners = new java.util.ArrayList<>();
        Object raw = body == null ? null : body.get("owners");
        if (raw instanceof List<?> list) {
            for (Object o : list) {
                if (o != null && !o.toString().isBlank()) owners.add(o.toString().trim());
            }
        } else if (body != null && body.get("assignee") != null) {
            owners.add(body.get("assignee").toString().trim());
        }
        return inventoryService.setOwners(id, owners, AuthContext.tenantId());
    }

    @GetMapping("/inventory/assets/{id}/blast-radius")
    public Map<String, Object> blastRadius(@PathVariable UUID id,
                                           @RequestParam(defaultValue = "2") int depth) {
        return securityGraphService.query(id.toString(), depth, AuthContext.tenantId());
    }

    @GetMapping("/inventory/graph/query")
    public Map<String, Object> graphQuery(@RequestParam(required = false) String provider,
                                          @RequestParam(required = false) String type,
                                          @RequestParam(required = false) String relation,
                                          @RequestParam(required = false) String fromType,
                                          @RequestParam(required = false) String toType,
                                          @RequestParam(required = false) String nameContains,
                                          @RequestParam(required = false) String publicOnly,
                                          @RequestParam(required = false) String pathFrom,
                                          @RequestParam(required = false) String depth) {
        Map<String, String> filters = new LinkedHashMap<>();
        if (provider != null) filters.put("provider", provider);
        if (type != null) filters.put("type", type);
        if (relation != null) filters.put("relation", relation);
        if (fromType != null) filters.put("fromType", fromType);
        if (toType != null) filters.put("toType", toType);
        if (nameContains != null) filters.put("nameContains", nameContains);
        if (publicOnly != null) filters.put("publicOnly", publicOnly);
        if (pathFrom != null) filters.put("pathFrom", pathFrom);
        if (depth != null) filters.put("depth", depth);
        return graphQueryService.query(filters, AuthContext.tenantId());
    }

    @GetMapping("/cnapp/issues")
    public Map<String, Object> cnappIssues() {
        return securityGraphService.issuesQueue(AuthContext.tenantId());
    }

    @GetMapping("/cnapp/zero-trust/summary")
    public Map<String, Object> zeroTrustSummary() {
        return zeroTrustPostureService.summary(AuthContext.tenantId());
    }

    @GetMapping("/cnapp/attack-paths")
    public Map<String, Object> rankedAttackPaths(@RequestParam(defaultValue = "25") int limit) {
        return attackPathRankerService.rankedPaths(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/ciem/entitlements")
    public Map<String, Object> ciemEntitlements(@RequestParam String principal) {
        return ciemEntitlementService.entitlements(principal, AuthContext.tenantId());
    }

    @GetMapping("/cnapp/ciem/risky-principals")
    public Map<String, Object> ciemRiskyPrincipals(@RequestParam(defaultValue = "25") int limit) {
        return ciemEntitlementService.riskyPrincipals(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    /**
     * Access Graph pack (Wiz+Veza-inspired identity\u2192resource authorization over the inventory
     * CIEM graph). See {@link AccessGraphService} javadoc for scope/positioning. VIEWER is enough
     * for all GETs here, matching the other read-only CNAPP endpoints.
     */
    @GetMapping("/cnapp/access/summary")
    public Map<String, Object> accessSummary() {
        return accessGraphService.summary(AuthContext.tenantId());
    }

    @GetMapping("/cnapp/access/who-can")
    public Map<String, Object> accessWhoCan(@RequestParam String resource,
                                            @RequestParam(defaultValue = "25") int limit) {
        return accessGraphService.whoCan(resource, CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/access/paths")
    public Map<String, Object> accessPaths(@RequestParam String from,
                                           @RequestParam String to,
                                           @RequestParam(defaultValue = "20") int limit) {
        return accessGraphService.accessPaths(from, to, CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/ciem/nhi")
    public Map<String, Object> ciemNhi(@RequestParam(defaultValue = "25") int limit) {
        return accessGraphService.nhi(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    /**
     * NHI governance catalog: ownership, lifecycle, agentic AI, standing privilege,
     * rotation, and blast-radius cues over inventory CIEM edges.
     */
    @GetMapping("/cnapp/ciem/nhi/governance")
    public Map<String, Object> nhiGovernance(@RequestParam(defaultValue = "50") int limit) {
        return nhiGovernanceService.governance(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    /**
     * Open industry-style NHI challenges still present for this tenant (ownership,
     * lifecycle, rotation, standing privilege, agentic AI, third-party trust, blast radius).
     */
    @GetMapping("/cnapp/ciem/nhi/challenges")
    public Map<String, Object> nhiOpenChallenges() {
        return nhiGovernanceService.openChallenges(AuthContext.tenantId());
    }

    @GetMapping("/cnapp/ciem/query")
    public Map<String, Object> ciemQuery(@RequestParam(required = false) String action,
                                         @RequestParam(required = false) String resource,
                                         @RequestParam(defaultValue = "false") boolean adminOnly,
                                         @RequestParam(defaultValue = "false") boolean unusedOnly,
                                         @RequestParam(defaultValue = "50") int limit) {
        return accessGraphService.queryEntitlements(action, resource, adminOnly, unusedOnly,
                CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/ciem/trusts")
    public Map<String, Object> ciemTrusts(@RequestParam(defaultValue = "25") int limit) {
        return accessGraphService.trusts(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/dspm/access")
    public Map<String, Object> dspmAccess(@RequestParam(required = false) String assetId,
                                          @RequestParam(defaultValue = "25") int limit) {
        return accessGraphService.dspmAccess(assetId, CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/access/issues")
    public Map<String, Object> accessIssues(@RequestParam(defaultValue = "50") int limit) {
        return accessGraphService.accessPathIssues(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    /**
     * Wiz/Falcon competitive pack: 10 control-plane capabilities (score, ASM, AI-SPM,
     * threat-intel, lateral, secret blast, VPR, CDR, identity risk, executive brief).
     * Honest scope: inventory/EDR/finding correlation — not proprietary sensors or SaaS parity.
     */
    @GetMapping("/cnapp/posture/score")
    public Map<String, Object> postureScore() {
        return postureScoreService.score(AuthContext.tenantId());
    }

    @GetMapping("/cnapp/asm/exposure")
    public Map<String, Object> attackSurface(@RequestParam(defaultValue = "25") int limit) {
        return attackSurfaceService.exposure(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/ai-spm/summary")
    public Map<String, Object> aiSpmSummary(@RequestParam(defaultValue = "25") int limit) {
        return aiSpmService.summary(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/threat-intel/matches")
    public Map<String, Object> threatIntelMatches(@RequestParam(defaultValue = "25") int limit) {
        return threatIntelCorrelateService.matches(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/lateral-movement")
    public Map<String, Object> lateralMovement(@RequestParam(defaultValue = "25") int limit) {
        return lateralMovementService.paths(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/secrets/blast-radius")
    public Map<String, Object> secretBlastRadius(@RequestParam(defaultValue = "25") int limit) {
        return secretBlastRadiusService.blastRadius(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/vulns/prioritized")
    public Map<String, Object> vulnsPrioritized(@RequestParam(defaultValue = "25") int limit) {
        return vulnPrioritizationService.prioritized(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/cdr/detections")
    public Map<String, Object> cdrDetections(@RequestParam(defaultValue = "25") int limit) {
        return cloudDetectionService.detections(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/identity/risk")
    public Map<String, Object> identityRisk(@RequestParam(defaultValue = "25") int limit) {
        return identityRiskService.risk(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/executive/brief")
    public Map<String, Object> executiveBrief() {
        return executiveBriefService.brief(AuthContext.tenantId());
    }

    @GetMapping("/cnapp/dspm/summary")
    public Map<String, Object> dspmSummary(@RequestParam(defaultValue = "25") int limit) {
        return dspmService.summary(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/edr/uncovered-compute")
    public Map<String, Object> uncoveredPublicCompute(@RequestParam(defaultValue = "50") int limit) {
        return cloudEdrCoverageService.uncoveredPublicCompute(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/cnapp/code-to-cloud")
    public Map<String, Object> codeToCloud() {
        return codeToCloudService.link(AuthContext.tenantId());
    }

    @GetMapping("/cnapp/agentless/summary")
    public Map<String, Object> agentlessSummary() {
        return agentlessCloudService.summary(AuthContext.tenantId());
    }

    @GetMapping("/cnapp/image-agentless/summary")
    public Map<String, Object> imageAgentlessSummary() {
        return imageAgentlessService.summary(AuthContext.tenantId());
    }

    @GetMapping("/cnapp/image-agentless/images/{digestOrId}")
    public Map<String, Object> imageAgentlessDetail(@PathVariable String digestOrId) {
        return imageAgentlessService.imageDetail(digestOrId, AuthContext.tenantId());
    }

    @GetMapping("/cnapp/snapshot-agentless/summary")
    public Map<String, Object> snapshotAgentlessSummary() {
        return snapshotAgentlessService.summary(AuthContext.tenantId());
    }

    @GetMapping("/cnapp/snapshot-agentless/disks/{idOrExternal}")
    public Map<String, Object> snapshotAgentlessDetail(@PathVariable String idOrExternal) {
        return snapshotAgentlessService.diskDetail(idOrExternal, AuthContext.tenantId());
    }

    @GetMapping("/cnapp/snapshot-agentless/mounts")
    public Map<String, Object> snapshotAgentlessMounts(@RequestParam(required = false) String base) {
        return snapshotAgentlessService.discoverLocalMounts(base);
    }

    @PostMapping("/cnapp/snapshot-agentless/scan-fs")
    public Map<String, Object> snapshotAgentlessScanFs(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        String mountPath = body == null || body.get("mountPath") == null ? "" : body.get("mountPath").toString();
        String bindAsset = body == null || body.get("bindAsset") == null ? null : body.get("bindAsset").toString();
        return snapshotAgentlessService.scanMountedFilesystem(mountPath, bindAsset, AuthContext.tenantId());
    }

    @PostMapping("/cnapp/toxic-paths/evaluate")
    public Map<String, Object> evaluateToxicPaths() {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> enrich = securityGraphService.enrich(AuthContext.tenantId());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("edgesAdded", enrich.get("edgesAdded"));
        out.put("edgeCount", enrich.get("edgeCount"));
        out.put("toxicPathCount", enrich.get("toxicPathCount"));
        out.put("toxicPaths", enrich.get("toxicPaths"));
        out.put("tenantId", enrich.get("tenantId"));
        return out;
    }

    @GetMapping("/cnapp/k8s-to-cloud")
    public Map<String, Object> k8sToCloud() {
        return k8sCloudLinker.link();
    }

    @GetMapping("/cnapp/sla")
    public Map<String, Object> slaDashboard() {
        return findingSlaService.dashboard();
    }

    @GetMapping("/cnapp/playbooks")
    public List<Map<String, Object>> playbooks() {
        return playbookService.list();
    }

    @GetMapping("/cnapp/playbooks/match")
    public Map<String, Object> playbookMatch(@RequestParam(required = false) UUID findingId,
                                             @RequestParam(required = false) String category,
                                             @RequestParam(required = false) String subCategory) {
        return playbookService.matchQuery(findingId, category, subCategory);
    }

    @GetMapping("/compliance/summary")
    public Map<String, Object> complianceSummary() {
        return compliancePackService.summary();
    }

    @GetMapping("/compliance/{packId}")
    public Map<String, Object> compliancePack(@PathVariable String packId) {
        return compliancePackService.evaluate(packId);
    }

    /**
     * Live Prowler CIS/CSPM run (open-source). Prefer IMPORT of exported JSON when CLI unavailable.
     */
    @PostMapping("/compliance/prowler")
    public Map<String, Object> complianceProwler(@RequestBody(required = false) Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, String> req = body == null ? Map.of() : body;
        String provider = req.getOrDefault("provider", "aws");
        String region = req.getOrDefault("region", req.getOrDefault("project", ""));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("available", prowlerRunner.available());
        out.put("provider", provider);
        out.put("region", region);
        out.put("cue", "open-source Prowler — not Wiz CSPM SaaS");
        if (!prowlerRunner.available()) {
            out.put("findings", List.of());
            out.put("count", 0);
            out.put("hint", "Install prowler on PATH or IMPORT samples/cloud/prowler-sample.json");
            out.put("error", "prowler not available on PATH");
            return out;
        }
        List<FindingDraft> drafts = prowlerRunner.scan(provider, region);
        List<Map<String, Object>> findings = new java.util.ArrayList<>();
        for (FindingDraft d : drafts) {
            if (findings.size() >= 50) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("title", d.getTitle());
            row.put("severity", d.getSeverity() == null ? null : d.getSeverity().name());
            row.put("subCategory", d.getSubCategory());
            row.put("location", d.getLocation());
            findings.add(row);
        }
        out.put("findings", findings);
        out.put("count", drafts.size());
        if (prowlerRunner.lastError() != null) {
            out.put("error", prowlerRunner.lastError());
        }
        return out;
    }

    @GetMapping("/edr/overview")
    public Map<String, Object> edrOverview() {
        Map<String, Object> o = new LinkedHashMap<>(edrConsoleService.overview());
        o.putAll(edrDeepConsoleService.deepOverview());
        return o;
    }

    @GetMapping("/edr/agents")
    public List<EdrAgentEntity> edrAgents() {
        return edrConsoleService.agents();
    }

    @GetMapping("/edr/alerts")
    public List<EdrAlertEntity> edrAlerts() {
        return edrConsoleService.openAlerts();
    }

    @GetMapping("/edr/incidents")
    public List<EdrIncidentEntity> edrIncidents() {
        return edrDeepConsoleService.incidents();
    }

    @GetMapping("/edr/iocs")
    public List<EdrIocEntity> edrIocs() {
        return edrDeepConsoleService.iocs();
    }

    @GetMapping("/edr/host-vulns")
    public List<HostVulnEntity> edrHostVulns() {
        return edrDeepConsoleService.hostVulns();
    }

    @GetMapping("/edr/policies")
    public List<EdrPolicyEntity> edrPolicies() {
        return edrDeepConsoleService.policies();
    }

    @GetMapping("/edr/assets")
    public List<EdrSyncedAssetEntity> edrAssets(@RequestParam(required = false) String kind) {
        return edrDeepConsoleService.syncedAssets(kind);
    }

    @GetMapping("/edr/coverage")
    public Map<String, Object> edrCoverage() {
        Map<String, Object> m = new LinkedHashMap<>(edrDeepConsoleService.coverage());
        Map<String, Object> cloud = cloudEdrCoverageService.uncoveredPublicCompute(50, AuthContext.tenantId());
        m.put("publicCompute", cloud.get("publicCompute"));
        m.put("coveredPublicCompute", cloud.get("coveredPublicCompute"));
        m.put("uncoveredPublicCompute", cloud.get("uncoveredPublicCompute"));
        m.put("uncovered", cloud.get("uncovered"));
        return m;
    }

    /** @deprecated use {@code GET /edr/assets} */
    @GetMapping("/edr/falcon/assets")
    public List<EdrSyncedAssetEntity> falconAssetsCompat(@RequestParam(required = false) String kind) {
        return edrAssets(kind);
    }

    /** @deprecated use {@code GET /edr/coverage} */
    @GetMapping("/edr/falcon/coverage")
    public Map<String, Object> falconCoverageCompat() {
        return edrCoverage();
    }

    @PostMapping("/edr/ingest")
    public Map<String, Object> edrIngest(@RequestBody String json,
                                         @RequestParam(defaultValue = "auto") String format) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return edrConsoleService.ingestJson(json, format);
    }

    @PostMapping("/runtime/falco/ingest")
    public Map<String, Object> falcoIngest(@RequestBody Object body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return runtimeIngestService.ingestFalco(body);
    }

    @PostMapping("/runtime/osquery/ingest")
    public Map<String, Object> osqueryIngest(@RequestBody Object body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return runtimeIngestService.ingestOsquery(body);
    }

    @PostMapping("/runtime/wazuh/ingest")
    public Map<String, Object> wazuhIngest(@RequestBody Object body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return runtimeIngestService.ingestWazuh(body);
    }

    @GetMapping("/runtime/summary")
    public Map<String, Object> runtimeSummary() {
        return runtimeIngestService.summary();
    }

    @GetMapping("/cnapp/continuous/status")
    public Map<String, Object> continuousStatus() {
        return continuousCnappService.status();
    }

    @PostMapping("/edr/sync")
    public Map<String, Object> edrSync(@RequestParam(defaultValue = "auto") String provider) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> base = new LinkedHashMap<>(edrConsoleService.syncLive(provider));
        base.put("deep", edrDeepConsoleService.syncDeep(provider));
        return base;
    }

    @PostMapping("/edr/sync/deep")
    public Map<String, Object> edrSyncDeep(@RequestParam(defaultValue = "auto") String provider) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return edrDeepConsoleService.syncDeep(provider);
    }

    @PostMapping("/edr/alerts/{id}/triage")
    public EdrAlertEntity triage(@PathVariable UUID id, @RequestBody Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return edrConsoleService.triage(id, body.getOrDefault("status", "closed"));
    }

    @PostMapping("/edr/incidents/{id}/triage")
    public EdrIncidentEntity triageIncident(@PathVariable UUID id, @RequestBody Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return edrDeepConsoleService.triageIncident(id, body.getOrDefault("status", "closed"));
    }

    @PostMapping("/edr/agents/{id}/contain")
    public Map<String, Object> contain(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return edrConsoleService.contain(id, body);
    }

    @PostMapping("/edr/agents/{id}/lift")
    public Map<String, Object> liftContain(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return edrConsoleService.liftContain(id, body);
    }

    @PostMapping("/edr/agents/{id}/rtr")
    public Map<String, Object> rtr(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return edrDeepConsoleService.runRtr(id, String.valueOf(body.getOrDefault("command", "")), body);
    }

    @PostMapping("/iast/events")
    public Map<String, Object> iastIngest(@RequestBody List<Map<String, Object>> events) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return iastIngestService.ingest(events);
    }

    @GetMapping("/iast/events")
    public List<IastEventEntity> iastEvents() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return iastIngestService.recent();
    }
}
