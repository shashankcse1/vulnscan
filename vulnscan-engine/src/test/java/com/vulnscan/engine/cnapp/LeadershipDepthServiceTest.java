package com.vulnscan.engine.cnapp;

import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.LeadershipScorecardSnapshotRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.ComplianceDriftDeltaService;
import com.vulnscan.engine.runtime.RuntimeCorrelationService;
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
class LeadershipDepthServiceTest {

    @Mock LeadershipScorecardService scorecardService;
    @Mock VulnPrioritizationService vulnPrioritizationService;
    @Mock CloudAssetRepository assetRepository;
    @Mock ApplicationRepository applicationRepository;
    @Mock FindingRepository findingRepository;
    @Mock SbomRepository sbomRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock LeadershipScorecardSnapshotRepository snapshotRepository;
    @Mock CloudDetectionService cloudDetectionService;
    @Mock RuntimeCorrelationService runtimeCorrelationService;
    @Mock CompliancePackService compliancePackService;
    @Mock ComplianceDriftDeltaService complianceDriftDeltaService;
    @Mock FindingSlaService findingSlaService;
    @Mock BoardDigestService boardDigestService;
    @Mock AuditService auditService;

    LeadershipDepthService depth;

    @BeforeEach
    void setUp() {
        when(scorecardService.scorecard(nullable(UUID.class))).thenReturn(Map.of(
                "compositeScore", 75, "grade", "B", "dimensions", List.of(),
                "drivers", List.of(), "postureScore", 70, "recommendations", List.of("Keep going")));
        when(scorecardService.coverageCompleteness(nullable(UUID.class))).thenReturn(Map.of(
                "assetCount", 0, "uncoveredPublicCompute", 0));
        when(scorecardService.attackPathSummary(nullable(UUID.class))).thenReturn(Map.of("pathCount", 0));
        when(scorecardService.complianceMaturity(nullable(UUID.class))).thenReturn(Map.of(
                "failedControls", 0, "scorePercent", 100.0));
        when(scorecardService.honestGaps()).thenReturn(Map.of("gaps", List.of(), "count", 0, "cue", "gaps"));
        when(scorecardService.boardPack(nullable(UUID.class))).thenReturn(Map.of(
                "scorecard", Map.of(), "board", Map.of(), "cue", "board"));
        when(vulnPrioritizationService.prioritized(anyInt(), nullable(UUID.class))).thenReturn(Map.of(
                "vulnerabilities", List.of(), "count", 0, "kevCount", 0));
        when(assetRepository.findAll()).thenReturn(List.of());
        when(applicationRepository.findAll()).thenReturn(List.of());
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());
        when(sbomRepository.findAll()).thenReturn(List.of());
        when(edgeRepository.findAll()).thenReturn(List.of());
        when(snapshotRepository.findByCapturedAtAfterOrderByCapturedAtAsc(org.mockito.ArgumentMatchers.any()))
                .thenReturn(List.of());
        when(snapshotRepository.save(org.mockito.ArgumentMatchers.any())).thenAnswer(inv -> inv.getArgument(0));
        when(snapshotRepository.deleteByCapturedAtBefore(org.mockito.ArgumentMatchers.any())).thenReturn(0L);
        when(cloudDetectionService.detections(anyInt(), nullable(UUID.class))).thenReturn(Map.of(
                "detections", List.of(), "detectionCount", 0, "count", 0));
        when(runtimeCorrelationService.pathJoins(anyInt(), nullable(UUID.class))).thenReturn(Map.of(
                "joins", List.of(), "count", 0));
        when(compliancePackService.summary()).thenReturn(Map.of("scorePercent", 100.0));
        when(complianceDriftDeltaService.history(anyInt())).thenReturn(Map.of("snapshots", List.of(), "count", 0));
        when(findingSlaService.dashboard()).thenReturn(Map.of("overdue", 0, "dueSoon7d", 0, "openSampled", 0));
        when(boardDigestService.boardJson(nullable(UUID.class))).thenReturn(Map.of("grade", "B"));
        when(auditService.exportSince(org.mockito.ArgumentMatchers.any(), anyInt(), nullable(UUID.class)))
                .thenReturn(List.of());

        depth = new LeadershipDepthService(
                scorecardService, vulnPrioritizationService, assetRepository, applicationRepository,
                findingRepository, sbomRepository, edgeRepository, snapshotRepository,
                cloudDetectionService, runtimeCorrelationService, compliancePackService,
                complianceDriftDeltaService, findingSlaService, boardDigestService, auditService);
    }

    @Test
    void depthBriefHasSevenCapabilities() {
        Map<String, Object> b = depth.depthBrief(null);
        assertEquals(7, b.get("capabilityCount"));
        assertNotNull(b.get("cue"));
    }

    @Test
    void depthEndpointsReturnCue() {
        assertCue(depth.businessContextRisk(10, null));
        assertCue(depth.snapshotScorecard(null));
        assertCue(depth.scorecardTrends(30, null));
        assertCue(depth.codeCloudRuntime(null));
        assertCue(depth.evidencePack(null));
        assertCue(depth.platformCompleteness(null));
        assertTrue(((Number) depth.platformCompleteness(null).get("completenessPercent")).doubleValue() >= 0);
        assertCue(depth.enrichedBoardPack(null));
    }

    private static void assertCue(Map<String, Object> m) {
        assertNotNull(m.get("cue"));
    }
}
