package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrIocEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.core.repository.EdrIocRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import com.vulnscan.engine.runtime.RuntimeIngestService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class WizFalconPackTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock EdrAgentRepository agentRepository;
    @Mock FindingRepository findingRepository;
    @Mock EdrIocRepository iocRepository;
    @Mock HostVulnRepository hostVulnRepository;
    @Mock EdrAlertRepository alertRepository;
    @Mock RuntimeIngestService runtimeIngestService;
    @Mock CiemEntitlementService ciemEntitlementService;
    @Mock EdrSyncedAssetRepository syncedAssetRepository;

    @Test
    void postureScorePenalizesBarePublicCompute() {
        CloudAssetEntity ec2 = asset("ec2", "web-1", true);
        ec2.setMetadataJson("{\"hostname\":\"web-1\"}");
        when(assetRepository.findAll()).thenReturn(List.of(ec2));
        when(agentRepository.findAll()).thenReturn(List.of());
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());

        Map<String, Object> score = new PostureScoreService(assetRepository, agentRepository, findingRepository)
                .score(null);
        assertTrue(((Number) score.get("score")).intValue() < 90);
        assertEquals(1, score.get("publicCompute"));
        assertEquals(0, score.get("agentedPublicCompute"));
    }

    @Test
    void attackSurfaceFlagsAdminPort() {
        CloudAssetEntity ec2 = asset("ec2", "bastion", true);
        UUID id = ec2.getId();
        CloudAssetEdgeEntity edge = new CloudAssetEdgeEntity();
        edge.setId(UUID.randomUUID());
        edge.setFromAssetId(id);
        edge.setToAssetId(id);
        edge.setRelation("opens:tcp/22");
        when(assetRepository.findAll()).thenReturn(List.of(ec2));
        when(edgeRepository.findAll()).thenReturn(List.of(edge));

        Map<String, Object> res = new AttackSurfaceService(assetRepository, edgeRepository)
                .exposure(10, null);
        assertEquals(1, res.get("internetFacing"));
        assertEquals(1, res.get("highRisk"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> surfaces = (List<Map<String, Object>>) res.get("surfaces");
        assertTrue((Boolean) surfaces.get(0).get("riskyAdminPort"));
    }

    @Test
    void aiSpmDetectsPublicBedrockEndpoint() {
        CloudAssetEntity ai = asset("ai-endpoint", "prod-bedrock-chat", true);
        ai.setTagsJson("{\"auth\":\"none\",\"provider\":\"bedrock\"}");
        when(assetRepository.findAll()).thenReturn(List.of(ai));
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());

        Map<String, Object> res = new AiSpmService(assetRepository, findingRepository).summary(10, null);
        assertEquals(1, res.get("aiAssets"));
        assertEquals(1, res.get("publicAi"));
        assertEquals(1, res.get("unauthenticatedHints"));
    }

    @Test
    void threatIntelMatchesHostIoc() {
        EdrIocEntity ioc = new EdrIocEntity();
        ioc.setId(UUID.randomUUID());
        ioc.setProvider("crowdstrike");
        ioc.setIocType("domain");
        ioc.setValue("evil.example.com");
        ioc.setSeverity("HIGH");
        EdrAgentEntity agent = new EdrAgentEntity();
        agent.setId(UUID.randomUUID());
        agent.setHostname("evil.example.com");
        agent.setExternalId("aid-1");
        when(iocRepository.findTop200ByOrderByCreatedAtDesc()).thenReturn(List.of(ioc));
        when(assetRepository.findAll()).thenReturn(List.of());
        when(agentRepository.findAll()).thenReturn(List.of(agent));
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());

        Map<String, Object> res = new ThreatIntelCorrelateService(
                iocRepository, assetRepository, agentRepository, findingRepository)
                .matches(10, null);
        assertEquals(1, res.get("hostHits"));
        assertEquals(1, res.get("count"));
    }

    @Test
    void vulnPrioritizationBoostsKevReachable() {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setTitle("Remote RCE");
        f.setCveId("CVE-2024-1234");
        f.setSeverity(Severity.CRITICAL);
        f.setStatus(FindingStatus.OPEN);
        f.setKev(true);
        f.setEpss(0.9);
        f.setExposure(Exposure.PUBLIC);
        f.setComplianceTags("REACHABLE");
        f.setRiskScore(90);
        f.setCategory(FindingCategory.CVE);
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(f));
        when(hostVulnRepository.findTop200ByOrderByCreatedAtDesc()).thenReturn(List.of());

        Map<String, Object> res = new VulnPrioritizationService(findingRepository, hostVulnRepository)
                .prioritized(10, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> vulns = (List<Map<String, Object>>) res.get("vulnerabilities");
        assertFalse(vulns.isEmpty());
        assertEquals("P0", vulns.get(0).get("priority"));
        assertTrue(((Number) vulns.get(0).get("vpr")).intValue() >= 85);
    }

    @Test
    void secretBlastRadiusListsSecretAssetReaders() {
        CloudAssetEntity secret = asset("secretsmanager-secret", "prod/db/password", false);
        CloudAssetEntity role = asset("iam-role", "app-role", false);
        CloudAssetEdgeEntity edge = new CloudAssetEdgeEntity();
        edge.setId(UUID.randomUUID());
        edge.setFromAssetId(role.getId());
        edge.setToAssetId(secret.getId());
        edge.setRelation("can-read-secret");
        when(assetRepository.findAll()).thenReturn(List.of(secret, role));
        when(edgeRepository.findAll()).thenReturn(List.of(edge));
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());

        Map<String, Object> res = new SecretBlastRadiusService(
                assetRepository, edgeRepository, findingRepository)
                .blastRadius(10, null);
        assertEquals(1, res.get("secretAssets"));
        assertEquals(1, res.get("secretsWithReaders"));
    }

    @Test
    void identityRiskFlagsUnusedAdmin() {
        CloudAssetEntity admin = asset("iam-role", "OrgAdmin", false);
        admin.setMetadataJson("{\"lastUsed\":\"never\",\"AdministratorAccess\":true}");
        when(ciemEntitlementService.listIdentityAssets(null)).thenReturn(List.of(admin));
        when(edgeRepository.findAll()).thenReturn(List.of());
        when(syncedAssetRepository.findAll()).thenReturn(List.of());

        Map<String, Object> res = new IdentityRiskService(
                edgeRepository, ciemEntitlementService, syncedAssetRepository)
                .risk(10, null);
        assertEquals(1, res.get("adminEquivalent"));
        assertEquals(1, res.get("unusedAdmin"));
    }

    @Test
    void cdrDetectsPublicAdminPort() {
        CloudAssetEntity ec2 = asset("ec2", "jump", true);
        CloudAssetEdgeEntity edge = new CloudAssetEdgeEntity();
        edge.setId(UUID.randomUUID());
        edge.setFromAssetId(ec2.getId());
        edge.setToAssetId(ec2.getId());
        edge.setRelation("opens:tcp/22");
        when(assetRepository.findAll()).thenReturn(List.of(ec2));
        when(edgeRepository.findAll()).thenReturn(List.of(edge));
        when(alertRepository.findTop100ByOrderByCreatedAtDesc()).thenReturn(List.of());
        when(runtimeIngestService.issueCues(15)).thenReturn(List.of());

        Map<String, Object> res = new CloudDetectionService(
                assetRepository, edgeRepository, alertRepository, runtimeIngestService)
                .detections(10, null);
        assertTrue(((Number) res.get("detectionCount")).intValue() >= 1);
        @SuppressWarnings("unchecked")
        Map<String, Integer> byRule = (Map<String, Integer>) res.get("byRule");
        assertTrue(byRule.containsKey("CDR-PUBLIC-ADMIN-PORT"));
    }

    private static CloudAssetEntity asset(String type, String name, boolean pub) {
        CloudAssetEntity a = new CloudAssetEntity();
        a.setId(UUID.randomUUID());
        a.setProvider("aws");
        a.setAssetType(type);
        a.setExternalId("arn:aws:" + type + ":" + name);
        a.setName(name);
        a.setPublicExposure(pub);
        a.setCriticality(3);
        return a;
    }
}
