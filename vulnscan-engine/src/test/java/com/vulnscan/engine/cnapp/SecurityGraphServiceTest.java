package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SecurityGraphServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock EdrAgentRepository agentRepository;
    @Mock HostVulnRepository hostVulnRepository;
    @Mock FindingRepository findingRepository;
    @Mock AttackPathRankerService attackPathRankerService;
    @Mock AccessGraphService accessGraphService;

    @Test
    void enrichLinksIdentityToData() {
        CloudAssetEntity role = new CloudAssetEntity();
        role.setId(UUID.randomUUID());
        role.setProvider("aws");
        role.setAssetType("iam-role");
        role.setExternalId("Admin");
        role.setName("Admin");
        role.setAccountId("111");
        CloudAssetEntity bucket = new CloudAssetEntity();
        bucket.setId(UUID.randomUUID());
        bucket.setProvider("aws");
        bucket.setAssetType("s3");
        bucket.setExternalId("data");
        bucket.setName("data");
        bucket.setAccountId("111");
        bucket.setPublicExposure(true);

        when(assetRepository.findAll()).thenReturn(List.of(role, bucket));
        when(edgeRepository.existsByFromAssetIdAndToAssetIdAndRelation(any(), any(), any())).thenReturn(false);
        when(edgeRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(edgeRepository.count()).thenReturn(1L);
        when(edgeRepository.findAll()).thenReturn(List.of());
        when(agentRepository.findAll()).thenReturn(List.of());
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());
        when(attackPathRankerService.rankedPaths(12, null)).thenReturn(Map.of("paths", List.of(), "count", 0));
        PathToxicComboService pathToxic = org.mockito.Mockito.mock(PathToxicComboService.class);
        when(pathToxic.evaluateReport(null)).thenReturn(Map.of("toxicPaths", List.of(), "count", 0));
        var runtime = org.mockito.Mockito.mock(com.vulnscan.engine.runtime.RuntimeIngestService.class);
        when(runtime.issueCues(20)).thenReturn(List.of());
        Map<String, Object> osqueryCue = Map.of("title", "Runtime (osquery): host-1", "severity", "HIGH",
                "category", "RUNTIME", "type", "OSQUERY_SENSITIVE_LISTENER");
        when(runtime.osqueryIssueCues(20)).thenReturn(List.of(osqueryCue));
        when(accessGraphService.accessPathIssues(30, null)).thenReturn(Map.of("issues", List.of(), "count", 0));

        DetectPathOpsService detectPath = org.mockito.Mockito.mock(DetectPathOpsService.class);
        when(detectPath.toxicScoreboard(8, null)).thenReturn(Map.of("scoreboard", List.of(), "count", 0));
        when(detectPath.ownerCoverage(null)).thenReturn(Map.of("gaps", List.of()));
        when(detectPath.sensorVersionDrift(8, null)).thenReturn(Map.of("items", List.of()));
        DetectRemediationService detectRem = org.mockito.Mockito.mock(DetectRemediationService.class);
        when(detectRem.unusedEntitlementBurnDown(8, null)).thenReturn(Map.of("items", List.of()));
        when(detectRem.imageCveFanOut(8, null)).thenReturn(Map.of("items", List.of()));
        IdentityDepthService identityDepth = org.mockito.Mockito.mock(IdentityDepthService.class);
        when(identityDepth.issueCues(12, null)).thenReturn(List.of());

        SecurityGraphService svc = new SecurityGraphService(assetRepository, edgeRepository,
                agentRepository, hostVulnRepository, findingRepository, attackPathRankerService, pathToxic, runtime,
                accessGraphService, detectPath, detectRem, identityDepth);
        Map<String, Object> res = svc.enrich();
        assertTrue(((Number) res.get("edgesAdded")).intValue() >= 1);

        Map<String, Object> issues = svc.issuesQueue();
        assertTrue(((Number) issues.get("count")).intValue() >= 1);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> issueList = (List<Map<String, Object>>) issues.get("issues");
        assertTrue(issueList.stream().anyMatch(i -> "OSQUERY_SENSITIVE_LISTENER".equals(i.get("type"))),
                "osquery issue cues should be merged into the issues queue alongside Falco");
    }
}
