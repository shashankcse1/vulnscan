package com.vulnscan.engine.cnapp;

import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.repository.ScheduleRepository;
import com.vulnscan.engine.compliance.ComplianceDriftDeltaService;
import com.vulnscan.engine.sla.FindingSlaService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class LeadershipScorecardServiceTest {

    @Mock PostureScoreService postureScoreService;
    @Mock HygienePostureService hygienePostureService;
    @Mock VulnPrioritizationService vulnPrioritizationService;
    @Mock AttackPathRankerService attackPathRankerService;
    @Mock CompliancePackService compliancePackService;
    @Mock ComplianceDriftDeltaService complianceDriftDeltaService;
    @Mock FindingSlaService findingSlaService;
    @Mock BoardDigestService boardDigestService;
    @Mock CloudEdrCoverageService cloudEdrCoverageService;
    @Mock CloudAssetRepository assetRepository;
    @Mock ApplicationRepository applicationRepository;
    @Mock RepositoryRepository repositoryRepository;
    @Mock ScheduleRepository scheduleRepository;

    LeadershipScorecardService service;

    @BeforeEach
    void setUp() {
        when(postureScoreService.score(nullable(UUID.class))).thenReturn(Map.of(
                "score", 72, "grade", "B", "compute", 0, "publicCompute", 0,
                "openCritical", 0, "openHigh", 0, "kevOpen", 0, "publicAssets", 0));
        when(hygienePostureService.sensorHealth(anyInt(), nullable(UUID.class))).thenReturn(Map.of(
                "agents", 0, "online", 0, "offline", 0, "reducedFunctionality", 0,
                "stale7d", 0, "count", 0));
        when(hygienePostureService.policyCoverage(anyInt(), nullable(UUID.class))).thenReturn(Map.of(
                "coverageScore", 0.0, "count", 0));
        when(hygienePostureService.staleAssets(anyInt(), anyInt(), nullable(UUID.class))).thenReturn(Map.of(
                "count", 0, "items", List.of()));
        when(hygienePostureService.multiCloudComparison(nullable(UUID.class))).thenReturn(Map.of(
                "clouds", List.of(), "count", 0));
        when(cloudEdrCoverageService.uncoveredPublicCompute(anyInt(), nullable(UUID.class))).thenReturn(Map.of(
                "uncoveredPublicCompute", 0, "uncovered", List.of()));
        when(attackPathRankerService.rankedPaths(anyInt(), nullable(UUID.class))).thenReturn(Map.of(
                "paths", List.of(), "count", 0));
        when(compliancePackService.summary()).thenReturn(Map.of(
                "frameworks", List.of(), "passedControls", 0, "failedControls", 0,
                "scorePercent", 100.0));
        when(complianceDriftDeltaService.history(anyInt())).thenReturn(Map.of(
                "snapshots", List.of(), "count", 0));
        when(findingSlaService.dashboard()).thenReturn(Map.of(
                "overdue", 0, "dueSoon7d", 0, "openSampled", 0));
        when(vulnPrioritizationService.prioritized(anyInt(), nullable(UUID.class))).thenReturn(Map.of(
                "vulnerabilities", List.of(), "count", 0, "kevCount", 0,
                "reachableCount", 0, "publicCount", 0));
        when(boardDigestService.boardJson(nullable(UUID.class))).thenReturn(Map.of(
                "grade", "B", "postureScore", 72, "digest", Map.of("headlines", List.of())));
        when(assetRepository.findAll()).thenReturn(List.of());
        when(applicationRepository.findAll()).thenReturn(List.of());
        when(repositoryRepository.findAll()).thenReturn(List.of());
        when(scheduleRepository.findAll()).thenReturn(List.of());

        service = new LeadershipScorecardService(
                postureScoreService, hygienePostureService, vulnPrioritizationService,
                attackPathRankerService, compliancePackService, complianceDriftDeltaService,
                findingSlaService, boardDigestService, cloudEdrCoverageService,
                assetRepository, applicationRepository, repositoryRepository, scheduleRepository);
    }

    @Test
    void scorecardHasSixDimensionsAndCue() {
        Map<String, Object> sc = service.scorecard(null);
        assertNotNull(sc.get("cue"));
        assertTrue(sc.get("compositeScore") instanceof Number);
        assertNotNull(sc.get("grade"));
        assertEquals(6, ((List<?>) sc.get("dimensions")).size());
    }

    @Test
    void briefHasEightCapabilities() {
        Map<String, Object> b = service.brief(null);
        assertEquals(8, b.get("capabilityCount"));
        assertEquals(8, ((List<?>) b.get("capabilities")).size());
        assertNotNull(b.get("cue"));
    }

    @Test
    void supportingEndpointsReturnCue() {
        assertCue(service.coverageCompleteness(null));
        assertCue(service.riskPriorities(10, null));
        assertCue(service.attackPathSummary(null));
        assertCue(service.complianceMaturity(null));
        assertCue(service.boardPack(null));
        assertCue(service.honestGaps());
        assertTrue(((Number) service.honestGaps().get("count")).intValue() >= 6);
    }

    private static void assertCue(Map<String, Object> m) {
        assertNotNull(m.get("cue"));
    }
}
