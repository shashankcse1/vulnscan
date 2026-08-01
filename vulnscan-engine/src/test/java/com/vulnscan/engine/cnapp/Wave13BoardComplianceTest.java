package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ComplianceSnapshotEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.ComplianceSnapshotRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.compliance.ComplianceDriftDeltaService;
import com.vulnscan.engine.sla.FindingSlaService;
import com.vulnscan.engine.sla.SlaBurndownService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class Wave13BoardComplianceTest {

    @Mock DailyDigestService dailyDigestService;
    @Mock FindingSlaService findingSlaService;
    @Mock PostureScoreService postureScoreService;
    @Mock FindingRepository findingRepository;
    @Mock CompliancePackService compliancePackService;
    @Mock ComplianceSnapshotRepository snapshotRepository;

    @Test
    void boardHtmlAndBurndownAndDrift() {
        when(dailyDigestService.daily(any())).thenReturn(Map.of(
                "subject", "Digest",
                "date", "2026-07-29",
                "headlines", List.of(Map.of("area", "POSTURE", "text", "Score 70")),
                "actions", List.of("Fix toxic")));
        when(findingSlaService.dashboard()).thenReturn(Map.of(
                "overdue", 2, "dueSoon7d", 1, "openSampled", 5));
        when(postureScoreService.score(any())).thenReturn(Map.of("score", 70, "grade", "C"));

        BoardDigestService board = new BoardDigestService(dailyDigestService, findingSlaService, postureScoreService);
        Map<String, Object> json = board.boardJson(null);
        assertEquals(70, json.get("postureScore"));
        String html = new String(board.boardHtml(null));
        assertTrue(html.contains("Board digest") || html.contains("Digest"));
        assertTrue(html.contains("Overdue"));
        byte[] pdf = board.boardPdf(null);
        assertTrue(pdf.length > 100);
        assertEquals('%', (char) pdf[0]);
        assertEquals('P', (char) pdf[1]);
        assertEquals('D', (char) pdf[2]);
        assertEquals('F', (char) pdf[3]);

        FindingEntity f = new FindingEntity();
        f.setId(java.util.UUID.randomUUID());
        f.setTitle("old");
        f.setSeverity(Severity.HIGH);
        f.setStatus(FindingStatus.OPEN);
        f.setFirstSeen(Instant.now().minus(40, ChronoUnit.DAYS));
        f.setSlaDueAt(Instant.now().minus(5, ChronoUnit.DAYS));
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(f));

        SlaBurndownService burn = new SlaBurndownService(findingRepository, findingSlaService);
        Map<String, Object> series = burn.burndown(14);
        assertEquals(14, series.get("windowDays"));
        assertTrue(((List<?>) series.get("series")).size() == 14);

        when(compliancePackService.summary()).thenReturn(Map.of(
                "frameworks", List.of(Map.of(
                        "id", "cis-aws-foundations",
                        "name", "CIS AWS",
                        "passed", 8,
                        "failed", 2,
                        "scorePercent", 80))));
        when(snapshotRepository.findByPackIdOrderByCapturedAtDesc("cis-aws-foundations")).thenReturn(List.of());
        when(snapshotRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        ComplianceDriftDeltaService drift = new ComplianceDriftDeltaService(compliancePackService, snapshotRepository);
        Map<String, Object> deltas = drift.captureAndDiff(null);
        assertEquals(1, deltas.get("count"));
        assertEquals("BASELINE", ((List<Map<String, Object>>) deltas.get("deltas")).get(0).get("direction"));
    }
}
