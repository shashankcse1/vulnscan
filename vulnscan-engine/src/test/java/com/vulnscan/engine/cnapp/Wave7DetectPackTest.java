package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrAlertEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.core.repository.EdrIncidentRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import com.vulnscan.engine.runtime.RuntimeIngestService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class Wave7DetectPackTest {

    @Mock EdrAlertRepository alertRepository;
    @Mock EdrIncidentRepository incidentRepository;
    @Mock EdrSyncedAssetRepository syncedAssetRepository;
    @Mock FindingRepository findingRepository;
    @Mock RuntimeIngestService runtimeIngestService;
    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock EdrAgentRepository agentRepository;
    @Mock AttackPathRankerService attackPathRankerService;
    @Mock PathToxicComboService pathToxicComboService;
    @Mock CiemEntitlementService ciemEntitlementService;
    @Mock ImageAgentlessService imageAgentlessService;
    @Mock PostureScoreService postureScoreService;
    @Mock RemediationCampaignRepository campaignRepository;
    @Mock com.vulnscan.engine.ticket.TicketingService ticketingService;

    @Test
    void timelineIncludesEdrAlert() {
        EdrAlertEntity alert = new EdrAlertEntity();
        alert.setId(UUID.randomUUID());
        alert.setProvider("crowdstrike");
        alert.setTitle("Credential dumping");
        alert.setSeverity("HIGH");
        alert.setHostname("api-host");
        alert.setTactic("Credential Access");
        alert.setCreatedAt(Instant.now());
        when(alertRepository.findTop100ByOrderByCreatedAtDesc()).thenReturn(List.of(alert));
        when(incidentRepository.findTop100ByOrderByUpdatedAtDesc()).thenReturn(List.of());
        when(syncedAssetRepository.findByKindOrderByNameAsc("falco")).thenReturn(List.of());
        when(runtimeIngestService.issueCues(25)).thenReturn(List.of());
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());

        Map<String, Object> res = new DetectionAnalyticsService(
                alertRepository, incidentRepository, syncedAssetRepository,
                findingRepository, runtimeIngestService)
                .timeline(10, null);
        assertEquals(1, res.get("count"));
    }

    @Test
    void mitreMapsCredentialAccess() {
        when(alertRepository.findTop100ByOrderByCreatedAtDesc()).thenReturn(List.of());
        when(runtimeIngestService.issueCues(40)).thenReturn(List.of());
        FindingEntity secret = new FindingEntity();
        secret.setId(UUID.randomUUID());
        secret.setTitle("AWS key in repo");
        secret.setCategory(FindingCategory.SECRET);
        secret.setSeverity(Severity.HIGH);
        secret.setStatus(FindingStatus.OPEN);
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(secret));

        Map<String, Object> res = new DetectionAnalyticsService(
                alertRepository, incidentRepository, syncedAssetRepository,
                findingRepository, runtimeIngestService)
                .mitreMap(10, null);
        assertTrue(((Number) res.get("coveredTactics")).intValue() >= 1);
    }

    @Test
    void ownerCoverageCountsUnowned() {
        CloudAssetEntity a = new CloudAssetEntity();
        a.setId(UUID.randomUUID());
        a.setProvider("aws");
        a.setAssetType("ec2");
        a.setExternalId("i-1");
        a.setName("web");
        a.setPublicExposure(true);
        a.setTagsJson("{}");
        when(assetRepository.findAll()).thenReturn(List.of(a));

        Map<String, Object> res = new DetectPathOpsService(
                attackPathRankerService, pathToxicComboService,
                assetRepository, agentRepository, findingRepository)
                .ownerCoverage(null);
        assertEquals(0.0, ((Number) res.get("coveragePercent")).doubleValue());
        assertEquals(1, res.get("publicUnowned"));
    }

    @Test
    void sensorDriftFlagsOldAgent() {
        EdrAgentEntity old = agent("host-old", "6.40.0");
        EdrAgentEntity mid = agent("host-mid", "7.10.0");
        EdrAgentEntity neu = agent("host-new", "7.18.0");
        when(agentRepository.findAll()).thenReturn(List.of(old, mid, neu));

        Map<String, Object> res = new DetectPathOpsService(
                attackPathRankerService, pathToxicComboService,
                assetRepository, agentRepository, findingRepository)
                .sensorVersionDrift(10, null);
        assertTrue(((Number) res.get("behindMedian")).intValue() >= 1);
    }

    @Test
    void createCampaignFromSuggestedKey() {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setTitle("lodash RCE");
        f.setPackageName("lodash");
        f.setCategory(FindingCategory.SCA);
        f.setSeverity(Severity.CRITICAL);
        f.setStatus(FindingStatus.OPEN);
        f.setRiskScore(90);
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(f));
        when(campaignRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(campaignRepository.findTop50ByOrderByCreatedAtDesc()).thenReturn(List.of());

        DetectRemediationService svc = new DetectRemediationService(
                findingRepository, assetRepository, edgeRepository,
                ciemEntitlementService, imageAgentlessService, campaignRepository, ticketingService);
        Map<String, Object> created = svc.createCampaign(Map.of("key", "SCA::lodash"), null);
        assertEquals("OPEN", created.get("status"));
        assertEquals(1, created.get("findingCount"));
    }

    @Test
    void unusedEntitlementBurnDownFindsNeverUsedAdmin() {
        CloudAssetEntity admin = new CloudAssetEntity();
        admin.setId(UUID.randomUUID());
        admin.setProvider("aws");
        admin.setAssetType("iam-role");
        admin.setExternalId("role/OrgAdmin");
        admin.setName("OrgAdmin");
        admin.setMetadataJson("{\"lastUsed\":\"never\"}");
        when(ciemEntitlementService.listIdentityAssets(null)).thenReturn(List.of(admin));
        when(edgeRepository.findAll()).thenReturn(List.of());

        DetectRemediationService svc = new DetectRemediationService(
                findingRepository, assetRepository, edgeRepository,
                ciemEntitlementService, imageAgentlessService, campaignRepository, ticketingService);
        Map<String, Object> res = svc.unusedEntitlementBurnDown(10, null);
        assertEquals(1, res.get("unusedAdmin"));
    }

    @Test
    void toxicScoreboardMergesKev() {
        when(pathToxicComboService.evaluateReport(null)).thenReturn(Map.of(
                "toxicPaths", List.of(Map.of("title", "public+critical", "score", 90, "severity", "CRITICAL")),
                "toxicPathCount", 1));
        FindingEntity kev = new FindingEntity();
        kev.setId(UUID.randomUUID());
        kev.setTitle("KEV RCE");
        kev.setCveId("CVE-2024-1");
        kev.setKev(true);
        kev.setExposure(Exposure.PUBLIC);
        kev.setSeverity(Severity.CRITICAL);
        kev.setStatus(FindingStatus.OPEN);
        kev.setRiskScore(95);
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(kev));

        Map<String, Object> res = new DetectPathOpsService(
                attackPathRankerService, pathToxicComboService,
                assetRepository, agentRepository, findingRepository)
                .toxicScoreboard(10, null);
        assertTrue(((Number) res.get("count")).intValue() >= 2);
    }

    @Test
    void pathEvidenceAddsSummary() {
        when(attackPathRankerService.rankedPaths(anyInt(), any())).thenReturn(Map.of(
                "paths", List.of(Map.of(
                        "path", List.of("internet", "web", "opens:tcp/443", "api"),
                        "score", 80,
                        "signals", List.of("public-entry"))),
                "count", 1));
        Map<String, Object> res = new DetectPathOpsService(
                attackPathRankerService, pathToxicComboService,
                assetRepository, agentRepository, findingRepository)
                .pathEvidence(5, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> paths = (List<Map<String, Object>>) res.get("paths");
        assertEquals(1, paths.size());
        assertTrue(String.valueOf(paths.get(0).get("evidenceSummary")).contains("score"));
    }

    @Test
    void dailyDigestRollsUp() {
        when(postureScoreService.score(null)).thenReturn(Map.of("score", 72, "grade", "B"));
        DetectionAnalyticsService analytics = org.mockito.Mockito.mock(DetectionAnalyticsService.class);
        DetectPathOpsService pathOps = org.mockito.Mockito.mock(DetectPathOpsService.class);
        DetectRemediationService rem = org.mockito.Mockito.mock(DetectRemediationService.class);
        when(analytics.timeline(10, null)).thenReturn(Map.of("count", 3, "bySource", Map.of("EDR_ALERT", 3)));
        when(analytics.mitreMap(5, null)).thenReturn(Map.of("coveragePercent", 40, "coveredTactics", 5));
        when(pathOps.pathEvidence(5, null)).thenReturn(Map.of("count", 2));
        when(pathOps.ownerCoverage(null)).thenReturn(Map.of("coveragePercent", 50.0, "publicUnowned", 1));
        when(pathOps.toxicScoreboard(5, null)).thenReturn(Map.of("count", 2, "kevPublicOrCritical", 1));
        when(pathOps.sensorVersionDrift(5, null)).thenReturn(Map.of("behindMedian", 1, "medianVersion", "7.10.0"));
        when(rem.listCampaigns(5, null)).thenReturn(Map.of("suggestedCount", 2, "activeCount", 0));
        when(rem.unusedEntitlementBurnDown(5, null)).thenReturn(Map.of("unusedAdmin", 1));
        when(rem.imageCveFanOut(5, null)).thenReturn(Map.of("fanOutCount", 1));

        Map<String, Object> digest = new DailyDigestService(analytics, pathOps, rem, postureScoreService)
                .daily(null);
        assertEquals(72, digest.get("postureScore"));
        assertTrue(String.valueOf(digest.get("subject")).contains("daily digest"));
        assertEquals(9, ((List<?>) digest.get("headlines")).size());
    }

    private static EdrAgentEntity agent(String host, String ver) {
        EdrAgentEntity a = new EdrAgentEntity();
        a.setId(UUID.randomUUID());
        a.setProvider("crowdstrike");
        a.setHostname(host);
        a.setAgentVersion(ver);
        a.setStatus("online");
        return a;
    }
}
