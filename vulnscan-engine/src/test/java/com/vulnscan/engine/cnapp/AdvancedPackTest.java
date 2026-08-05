package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrPolicyEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrPolicyRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AdvancedPackTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock EdrAgentRepository agentRepository;
    @Mock EdrPolicyRepository policyRepository;
    @Mock FindingRepository findingRepository;
    @Mock SbomRepository sbomRepository;
    @Mock CiemEntitlementService ciemEntitlementService;
    @Mock PathToxicComboService pathToxicComboService;
    @Mock CompliancePackService compliancePackService;

    @Test
    void staleAssetsDetectsOldInventory() {
        CloudAssetEntity old = asset("ec2", "legacy", false);
        old.setLastSeenAt(Instant.now().minus(60, ChronoUnit.DAYS));
        when(assetRepository.findAll()).thenReturn(List.of(old));
        Map<String, Object> res = new HygienePostureService(assetRepository, agentRepository, policyRepository)
                .staleAssets(30, 10, null);
        assertEquals(1, res.get("staleAssets"));
    }

    @Test
    void shadowItFlagsNoOwner() {
        CloudAssetEntity a = asset("s3", "mystery-bucket", true);
        a.setTagsJson("{}");
        a.setAccountId("unknown");
        when(assetRepository.findAll()).thenReturn(List.of(a));
        Map<String, Object> res = new HygienePostureService(assetRepository, agentRepository, policyRepository)
                .shadowIt(10, null);
        assertEquals(1, res.get("noOwner"));
        assertEquals(1, res.get("unknownAccount"));
    }

    @Test
    void sensorHealthFlagsRfm() {
        EdrAgentEntity agent = new EdrAgentEntity();
        agent.setId(UUID.randomUUID());
        agent.setProvider("crowdstrike");
        agent.setHostname("host-1");
        agent.setStatus("online");
        agent.setReducedFunctionality(true);
        agent.setLastSeenAt(Instant.now());
        when(agentRepository.findAll()).thenReturn(List.of(agent));
        Map<String, Object> res = new HygienePostureService(assetRepository, agentRepository, policyRepository)
                .sensorHealth(10, null);
        assertEquals(1, res.get("reducedFunctionality"));
        assertEquals(1, res.get("count"));
    }

    @Test
    void policyCoverageFlagsDisabled() {
        EdrPolicyEntity p = new EdrPolicyEntity();
        p.setId(UUID.randomUUID());
        p.setProvider("crowdstrike");
        p.setName("Prevention baseline");
        p.setPolicyType("prevention");
        p.setEnabled(false);
        when(policyRepository.findAllByOrderByNameAsc()).thenReturn(List.of(p));
        when(agentRepository.findAll()).thenReturn(List.of());
        Map<String, Object> res = new HygienePostureService(assetRepository, agentRepository, policyRepository)
                .policyCoverage(10, null);
        assertEquals(1, res.get("disabledPolicies"));
    }

    @Test
    void encryptionPostureFlagsUnencryptedBucket() {
        CloudAssetEntity bucket = asset("s3", "data", false);
        bucket.setMetadataJson("{\"encrypted\":false}");
        when(assetRepository.findAll()).thenReturn(List.of(bucket));
        Map<String, Object> res = new NetworkDataPostureService(assetRepository, edgeRepository)
                .encryptionPosture(10, null);
        assertEquals(1, res.get("unencrypted"));
    }

    @Test
    void containerEscapeFlagsPrivilegedPod() {
        CloudAssetEntity pod = asset("pod", "evil-pod", false);
        pod.setMetadataJson("{\"privileged\":true,\"hostNetwork\":true}");
        when(assetRepository.findAll()).thenReturn(List.of(pod));
        Map<String, Object> res = new IdentityWorkloadService(
                assetRepository, edgeRepository, ciemEntitlementService,
                org.mockito.Mockito.mock(com.vulnscan.engine.external.KyvernoCatalogSyncService.class),
                org.mockito.Mockito.mock(com.vulnscan.engine.external.KubescapeCatalogSyncService.class))
                .containerEscapeRisk(10, null);
        assertEquals(1, res.get("riskyWorkloads"));
    }

    @Test
    void orphanedIdentitiesDetectsUnusedNhi() {
        CloudAssetEntity role = asset("iam-role", "old-role", false);
        role.setMetadataJson("{\"lastUsed\":\"never\"}");
        when(ciemEntitlementService.listIdentityAssets(null)).thenReturn(List.of(role));
        when(edgeRepository.findAll()).thenReturn(List.of());
        Map<String, Object> res = new IdentityWorkloadService(
                assetRepository, edgeRepository, ciemEntitlementService,
                org.mockito.Mockito.mock(com.vulnscan.engine.external.KyvernoCatalogSyncService.class),
                org.mockito.Mockito.mock(com.vulnscan.engine.external.KubescapeCatalogSyncService.class))
                .orphanedIdentities(10, null);
        assertEquals(1, res.get("orphaned"));
    }

    @Test
    void remediationCampaignsGroupByPackage() {
        FindingEntity a = finding("CVE A", "lodash", Severity.CRITICAL);
        FindingEntity b = finding("CVE B", "lodash", Severity.HIGH);
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(a, b));
        ProgramIntelligenceService svc = new ProgramIntelligenceService(
                findingRepository, assetRepository, sbomRepository,
                pathToxicComboService, compliancePackService);
        Map<String, Object> res = svc.remediationCampaigns(10, null);
        assertEquals(1, res.get("count"));
    }

    @Test
    void autoTriagePrioritizesKev() {
        FindingEntity f = finding("RCE", "openssl", Severity.CRITICAL);
        f.setKev(true);
        f.setExposure(Exposure.PUBLIC);
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(f));
        ProgramIntelligenceService svc = new ProgramIntelligenceService(
                findingRepository, assetRepository, sbomRepository,
                pathToxicComboService, compliancePackService);
        Map<String, Object> res = svc.autoTriage(10, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> suggestions = (List<Map<String, Object>>) res.get("suggestions");
        assertEquals("PRIORITIZE_P0", suggestions.get(0).get("suggestedAction"));
    }

    @Test
    void criticalityHeatmapMarksHotCells() {
        CloudAssetEntity hot = asset("ec2", "prod-db-host", true);
        hot.setCriticality(5);
        when(assetRepository.findAll()).thenReturn(List.of(hot));
        ProgramIntelligenceService svc = new ProgramIntelligenceService(
                findingRepository, assetRepository, sbomRepository,
                pathToxicComboService, compliancePackService);
        Map<String, Object> res = svc.criticalityHeatmap(null);
        assertEquals(1L, ((Number) res.get("hotCells")).longValue());
    }

    @Test
    void webhookPreviewFiresOnCritical() {
        FindingEntity f = finding("Critical issue", "x", Severity.CRITICAL);
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(f));
        ProgramIntelligenceService svc = new ProgramIntelligenceService(
                findingRepository, assetRepository, sbomRepository,
                pathToxicComboService, compliancePackService);
        Map<String, Object> res = svc.webhookAlertPreview(10, null);
        assertEquals(1, res.get("wouldFire"));
    }

    @Test
    void multiCloudComparisonGroupsProviders() {
        when(assetRepository.findAll()).thenReturn(List.of(
                asset("ec2", "a", true),
                azure("vm", "b", false)));
        Map<String, Object> res = new HygienePostureService(assetRepository, agentRepository, policyRepository)
                .multiCloudComparison(null);
        assertTrue(((Number) res.get("count")).intValue() >= 2);
    }

    private static CloudAssetEntity asset(String type, String name, boolean pub) {
        CloudAssetEntity a = new CloudAssetEntity();
        a.setId(UUID.randomUUID());
        a.setProvider("aws");
        a.setAssetType(type);
        a.setExternalId("arn:" + name);
        a.setName(name);
        a.setPublicExposure(pub);
        a.setCriticality(3);
        a.setLastSeenAt(Instant.now());
        return a;
    }

    private static CloudAssetEntity azure(String type, String name, boolean pub) {
        CloudAssetEntity a = asset(type, name, pub);
        a.setProvider("azure");
        return a;
    }

    private static FindingEntity finding(String title, String pkg, Severity sev) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setTitle(title);
        f.setPackageName(pkg);
        f.setSeverity(sev);
        f.setStatus(FindingStatus.OPEN);
        f.setCategory(FindingCategory.SCA);
        f.setRiskScore(sev == Severity.CRITICAL ? 90 : 60);
        f.setFingerprint(UUID.randomUUID().toString());
        f.setFirstSeen(Instant.now().minus(10, ChronoUnit.DAYS));
        f.setLastSeen(Instant.now());
        return f;
    }
}
